"""Async real-time scan orchestrator with cancellation and live event streaming."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Optional

import httpx

from ..core.config import get_settings
from ..core.events import event_bus
from ..core.security import normalize_and_validate_target
from ..models.scan import (
    Finding,
    PROFILE_SCANNERS,
    ScanCreateRequest,
    ScanDetail,
    ScanEvent,
    ScanProfile,
    ScanStatus,
    ScannerProgress,
    SEVERITY_WEIGHT,
    Severity,
    utc_now_iso,
)
from ..scanners import SCANNER_REGISTRY, ScannerContext
from ..storage.repository import ScanRepository, repository


def calculate_risk_score(findings: list[Finding]) -> tuple[int, str]:
    raw = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    score = min(100, raw)
    if score >= 70:
        grade = "F"
    elif score >= 45:
        grade = "D"
    elif score >= 25:
        grade = "C"
    elif score >= 10:
        grade = "B"
    else:
        grade = "A"
    return score, grade


def count_severities(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


class ScanOrchestrator:
    """Runs authorized, non-destructive web assessments and streams real-time events."""

    def __init__(self, repo: Optional[ScanRepository] = None) -> None:
        self._repo = repo or repository
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._active: dict[str, ScanDetail] = {}

    async def start_scan(self, req: ScanCreateRequest) -> ScanDetail:
        if not req.authorized:
            raise ValueError("Authorization confirmation is required before starting a scan.")

        target_url = normalize_and_validate_target(req.target_url)
        selected = req.scanners or PROFILE_SCANNERS[req.profile]
        valid_names = [n for n in selected if n in SCANNER_REGISTRY]
        if not valid_names:
            raise ValueError("No valid scanners selected.")

        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        progress_list = [
            ScannerProgress(name=n, label=SCANNER_REGISTRY[n].label, status="pending")
            for n in valid_names
        ]
        detail = ScanDetail(
            scan_id=scan_id,
            target_url=target_url,
            profile=req.profile,
            status=ScanStatus.QUEUED,
            scanners=progress_list,
            started_at=utc_now_iso(),
        )
        self._active[scan_id] = detail
        await self._repo.save_scan(detail, [])

        settings = get_settings()
        max_pages = req.max_pages or (
            25 if req.profile == ScanProfile.FULL else settings.MAX_CRAWL_PAGES
        )
        max_depth = 3 if req.profile == ScanProfile.FULL else settings.MAX_CRAWL_DEPTH

        task = asyncio.create_task(self._execute(detail, valid_names, max_pages, max_depth))
        self._tasks[scan_id] = task
        return detail

    async def cancel_scan(self, scan_id: str) -> bool:
        task = self._tasks.get(scan_id)
        if task and not task.done():
            task.cancel()
            return True
        return False

    async def get_scan(self, scan_id: str) -> Optional[ScanDetail]:
        if scan_id in self._active:
            return self._active[scan_id]
        return await self._repo.get_scan(scan_id)

    async def _emit(self, scan_id: str, event_type: str, message: str, progress: int, payload: dict | None = None) -> None:
        await event_bus.publish(
            ScanEvent(
                scan_id=scan_id,
                type=event_type,
                message=message,
                progress=progress,
                payload=payload or {},
            )
        )

    async def _execute(self, detail: ScanDetail, scanner_names: list[str], max_pages: int, max_depth: int) -> None:
        settings = get_settings()
        start_perf = time.perf_counter()
        detail.status = ScanStatus.RUNNING
        detail.progress = 5
        await self._emit(
            detail.scan_id,
            "scan_started",
            f"Assessment started for {detail.target_url} ({detail.profile.value} profile)",
            detail.progress,
            {"target_url": detail.target_url, "scanners": scanner_names},
        )

        progress_by_name = {s.name: s for s in detail.scanners}
        total = len(scanner_names)

        async def on_finding(finding: Finding) -> None:
            detail.findings.append(finding)
            detail.total_findings = len(detail.findings)
            detail.severity_counts = count_severities(detail.findings)
            detail.risk_score, detail.risk_grade = calculate_risk_score(detail.findings)
            await self._emit(
                detail.scan_id,
                "finding",
                f"[{finding.severity.value.upper()}] {finding.title}",
                detail.progress,
                {
                    "finding": finding.model_dump(),
                    "risk_score": detail.risk_score,
                    "risk_grade": detail.risk_grade,
                    "severity_counts": detail.severity_counts,
                },
            )

        async def on_surface(kind: str, data: dict) -> None:
            if kind == "tls":
                detail.metadata["tls"] = data
            elif kind == "metadata":
                detail.metadata.update(data)
            await self._emit(
                detail.scan_id,
                "surface",
                f"Discovered {kind}",
                detail.progress,
                {"kind": kind, "data": data},
            )

        try:
            async with httpx.AsyncClient(
                timeout=settings.REQUEST_TIMEOUT_SECONDS,
                follow_redirects=True,
                verify=settings.VERIFY_TLS,
                headers={"User-Agent": settings.USER_AGENT},
                limits=httpx.Limits(max_connections=settings.MAX_CONCURRENT_REQUESTS),
            ) as client:
                # Warm initial request once so passive scanners reuse it cleanly
                initial_resp = None
                try:
                    await self._emit(detail.scan_id, "phase", "Performing initial HTTP handshake...", 8)
                    initial_resp = await client.get(detail.target_url)
                    detail.metadata["initial_status_code"] = initial_resp.status_code
                    detail.metadata["final_url"] = str(initial_resp.url)
                    detail.metadata["response_headers_count"] = len(initial_resp.headers)
                    await self._emit(
                        detail.scan_id,
                        "log",
                        f"Initial response: HTTP {initial_resp.status_code} ({str(initial_resp.url)})",
                        10,
                    )
                except httpx.HTTPError as exc:
                    detail.status = ScanStatus.FAILED
                    detail.error = f"Target unreachable: {exc}"
                    detail.completed_at = utc_now_iso()
                    detail.duration_ms = int((time.perf_counter() - start_perf) * 1000)
                    await self._emit(detail.scan_id, "scan_failed", detail.error, 100, {"error": detail.error})
                    await self._repo.save_scan(detail, event_bus.get_history(detail.scan_id))
                    return

                ctx = ScannerContext(
                    scan_id=detail.scan_id,
                    target_url=detail.target_url,
                    client=client,
                    max_pages=max_pages,
                    max_depth=max_depth,
                    on_finding=on_finding,
                    on_surface=on_surface,
                    initial_response=initial_resp,
                )

                for idx, name in enumerate(scanner_names, start=1):
                    scanner = SCANNER_REGISTRY[name]
                    sp = progress_by_name[name]
                    sp.status = "running"
                    await self._emit(
                        detail.scan_id,
                        "scanner_update",
                        f"Running {scanner.label}...",
                        detail.progress,
                        {"scanner": sp.model_dump()},
                    )
                    t0 = time.perf_counter()
                    try:
                        emitted = await scanner.run(ctx)
                        sp.findings_count = emitted
                        sp.status = "completed"
                        sp.message = f"{emitted} finding(s)"
                    except asyncio.CancelledError:
                        sp.status = "skipped"
                        raise
                    except Exception as exc:
                        sp.status = "error"
                        sp.message = str(exc)[:200]
                        await self._emit(
                            detail.scan_id,
                            "log",
                            f"Scanner '{name}' encountered an error: {sp.message}",
                            detail.progress,
                        )
                    finally:
                        sp.duration_ms = int((time.perf_counter() - t0) * 1000)

                    detail.discovered_urls = list(ctx.discovered_urls)
                    detail.technologies = list(ctx.technologies)
                    detail.forms = list(ctx.forms)
                    detail.progress = min(95, 10 + int((idx / total) * 85))
                    await self._emit(
                        detail.scan_id,
                        "scanner_update",
                        f"Finished {scanner.label} ({sp.findings_count} finding(s), {sp.duration_ms}ms)",
                        detail.progress,
                        {"scanner": sp.model_dump()},
                    )
                    await self._repo.save_scan(detail, event_bus.get_history(detail.scan_id))

            detail.status = ScanStatus.COMPLETED
            detail.progress = 100
            detail.completed_at = utc_now_iso()
            detail.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            detail.total_findings = len(detail.findings)
            detail.severity_counts = count_severities(detail.findings)
            detail.risk_score, detail.risk_grade = calculate_risk_score(detail.findings)

            await self._emit(
                detail.scan_id,
                "scan_completed",
                f"Completed with {detail.total_findings} finding(s) — Risk Score {detail.risk_score}/100 (Grade {detail.risk_grade})",
                100,
                {
                    "risk_score": detail.risk_score,
                    "risk_grade": detail.risk_grade,
                    "total_findings": detail.total_findings,
                    "severity_counts": detail.severity_counts,
                    "duration_ms": detail.duration_ms,
                },
            )
            await self._repo.save_scan(detail, event_bus.get_history(detail.scan_id))

        except asyncio.CancelledError:
            detail.status = ScanStatus.CANCELLED
            detail.completed_at = utc_now_iso()
            detail.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            await self._emit(detail.scan_id, "scan_cancelled", "Scan cancelled by user.", detail.progress)
            await self._repo.save_scan(detail, event_bus.get_history(detail.scan_id))
        except Exception as exc:
            detail.status = ScanStatus.FAILED
            detail.error = str(exc)[:300]
            detail.completed_at = utc_now_iso()
            detail.duration_ms = int((time.perf_counter() - start_perf) * 1000)
            await self._emit(detail.scan_id, "scan_failed", f"Scan failed: {detail.error}", detail.progress)
            await self._repo.save_scan(detail, event_bus.get_history(detail.scan_id))
        finally:
            await event_bus.close_scan(detail.scan_id)
            self._tasks.pop(detail.scan_id, None)
            self._active.pop(detail.scan_id, None)


orchestrator = ScanOrchestrator()
