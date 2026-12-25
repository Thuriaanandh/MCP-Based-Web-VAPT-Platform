"""Real Model Context Protocol (MCP) server for the Web VAPT Platform.

Exposes authorized, non-destructive web security assessment tools to any MCP client
(Claude Desktop, Cursor, Antigravity, VS Code Copilot, etc.) over stdio or HTTP.

Run:
    python mcp_server.py
"""

from __future__ import annotations

import asyncio
import json
from typing import Optional

import httpx
from mcp.server.fastmcp import FastMCP

from app.core.config import get_settings
from app.core.security import normalize_and_validate_target
from app.graph.exposure_graph import build_exposure_graph
from app.models.scan import ScanCreateRequest, ScanProfile
from app.orchestrator.engine import orchestrator
from app.reports.exporters import export_markdown, export_sarif
from app.scanners import SCANNER_REGISTRY, ScannerContext, list_scanners as _list_scanners
from app.storage.repository import repository

mcp = FastMCP("mcp-web-vapt")


async def _ensure_db() -> None:
    await repository.init()


@mcp.tool()
async def list_scanners() -> str:
    """List all built-in defensive web security scanner modules and their descriptions."""
    return json.dumps(_list_scanners(), indent=2)


@mcp.tool()
async def run_web_assessment(
    target_url: str,
    profile: str = "standard",
    authorized: bool = False,
    max_pages: int = 10,
) -> str:
    """Run an authorized, non-destructive web security assessment and return structured findings.

    Args:
        target_url: Target HTTP/HTTPS URL you are authorized to assess.
        profile: 'quick', 'standard', or 'full'.
        authorized: Must be True to confirm authorization for the target.
        max_pages: Maximum same-origin pages to crawl (1-50).
    """
    await _ensure_db()
    scan_profile = ScanProfile(profile) if profile in {p.value for p in ScanProfile} else ScanProfile.STANDARD
    detail = await orchestrator.start_scan(
        ScanCreateRequest(
            target_url=target_url,
            profile=scan_profile,
            authorized=authorized,
            max_pages=max(1, min(max_pages, 50)),
        )
    )
    # Wait until the scan finishes so the MCP caller receives final findings
    for _ in range(180):
        current = await orchestrator.get_scan(detail.scan_id)
        if current and current.status.value in {"completed", "failed", "cancelled"}:
            return json.dumps(current.model_dump(), indent=2)
        await asyncio.sleep(0.25)

    current = await orchestrator.get_scan(detail.scan_id)
    return json.dumps(current.model_dump() if current else {"scan_id": detail.scan_id, "status": "running"}, indent=2)


@mcp.tool()
async def quick_check_headers_and_tls(target_url: str, authorized: bool = False) -> str:
    """Fast passive check of TLS configuration, HTTP security headers, cookies, and CORS."""
    if not authorized:
        return json.dumps({"error": "Set authorized=True to confirm permission to assess this target."})
    validated = normalize_and_validate_target(target_url)
    settings = get_settings()
    findings = []
    surface: dict = {}

    async def on_finding(f):
        findings.append(f.model_dump())

    async def on_surface(kind, data):
        surface[kind] = data

    async with httpx.AsyncClient(
        timeout=settings.REQUEST_TIMEOUT_SECONDS,
        follow_redirects=True,
        verify=settings.VERIFY_TLS,
        headers={"User-Agent": settings.USER_AGENT},
    ) as client:
        resp = await client.get(validated)
        ctx = ScannerContext(
            scan_id="mcp-quick",
            target_url=validated,
            client=client,
            max_pages=1,
            max_depth=0,
            on_finding=on_finding,
            on_surface=on_surface,
            initial_response=resp,
        )
        for name in ("tls", "headers", "cookies", "cors", "tech"):
            await SCANNER_REGISTRY[name].run(ctx)

    return json.dumps(
        {"target_url": validated, "status_code": resp.status_code, "surface": surface, "findings": findings},
        indent=2,
    )


@mcp.tool()
async def list_recent_scans(limit: int = 20) -> str:
    """List recent scan summaries stored in the local database."""
    await _ensure_db()
    scans = await repository.list_scans(limit=max(1, min(limit, 100)))
    return json.dumps([s.model_dump() for s in scans], indent=2)


@mcp.tool()
async def get_scan_report(scan_id: str, format: str = "markdown") -> str:
    """Export a scan report in 'markdown', 'sarif', or 'json' format."""
    await _ensure_db()
    scan = await orchestrator.get_scan(scan_id)
    if not scan:
        return json.dumps({"error": f"Scan '{scan_id}' not found."})
    if format == "sarif":
        return export_sarif(scan)
    if format == "json":
        return json.dumps(scan.model_dump(), indent=2)
    return export_markdown(scan)


@mcp.tool()
async def get_exposure_graph(scan_id: str) -> str:
    """Return the NetworkX exposure graph (Target -> Host -> Tech/Surface -> Findings -> OWASP)."""
    await _ensure_db()
    scan = await orchestrator.get_scan(scan_id)
    if not scan:
        return json.dumps({"error": f"Scan '{scan_id}' not found."})
    return json.dumps(build_exposure_graph(scan).model_dump(), indent=2)


if __name__ == "__main__":
    mcp.run()
