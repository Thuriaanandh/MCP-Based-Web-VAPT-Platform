"""FastAPI REST, WebSocket, and SSE routes for real-time Web VAPT."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from fastapi.responses import PlainTextResponse, StreamingResponse

from ..core.config import get_settings
from ..core.events import event_bus
from ..core.security import TargetValidationError, enforce_rate_limit, verify_api_key
from ..graph.exposure_graph import build_exposure_graph
from ..models.scan import ExposureGraphResponse, ScanCreateRequest, ScanDetail, ScanSummary
from ..orchestrator.engine import orchestrator
from ..reports.exporters import export_html, export_json, export_markdown, export_sarif
from ..scanners import list_scanners
from ..storage.repository import repository

router = APIRouter()


@router.get("/health", tags=["system"])
async def health_check() -> dict:
    s = get_settings()
    return {
        "status": "ok",
        "service": s.APP_NAME,
        "version": s.APP_VERSION,
        "auth_enabled": bool(s.API_KEY.strip()),
        "allow_private_targets": s.ALLOW_PRIVATE_TARGETS,
        "scanners_count": len(list_scanners()),
    }


@router.get("/api/v1/scanners", tags=["scanners"], dependencies=[Depends(verify_api_key)])
async def get_scanners() -> dict:
    return {"scanners": list_scanners()}


@router.post(
    "/api/v1/scans",
    response_model=ScanDetail,
    status_code=status.HTTP_201_CREATED,
    tags=["scans"],
    dependencies=[Depends(verify_api_key), Depends(enforce_rate_limit)],
)
async def create_scan(req: ScanCreateRequest) -> ScanDetail:
    try:
        return await orchestrator.start_scan(req)
    except TargetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    "/api/v1/scans",
    response_model=list[ScanSummary],
    tags=["scans"],
    dependencies=[Depends(verify_api_key)],
)
async def list_scans(limit: int = Query(default=50, ge=1, le=200)) -> list[ScanSummary]:
    return await repository.list_scans(limit=limit)


@router.get(
    "/api/v1/scans/{scan_id}",
    response_model=ScanDetail,
    tags=["scans"],
    dependencies=[Depends(verify_api_key)],
)
async def get_scan(scan_id: str) -> ScanDetail:
    scan = await orchestrator.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return scan


@router.post(
    "/api/v1/scans/{scan_id}/cancel",
    tags=["scans"],
    dependencies=[Depends(verify_api_key)],
)
async def cancel_scan(scan_id: str) -> dict:
    cancelled = await orchestrator.cancel_scan(scan_id)
    return {"scan_id": scan_id, "cancelled": cancelled}


@router.delete(
    "/api/v1/scans/{scan_id}",
    tags=["scans"],
    dependencies=[Depends(verify_api_key)],
)
async def delete_scan(scan_id: str) -> dict:
    await orchestrator.cancel_scan(scan_id)
    deleted = await repository.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return {"scan_id": scan_id, "deleted": True}


@router.get(
    "/api/v1/scans/{scan_id}/events",
    tags=["realtime"],
    dependencies=[Depends(verify_api_key)],
)
async def get_scan_events(scan_id: str) -> dict:
    events = event_bus.get_history(scan_id)
    if not events:
        events = await repository.get_events(scan_id)
    return {"scan_id": scan_id, "events": [e.model_dump() for e in events]}


@router.get(
    "/api/v1/scans/{scan_id}/graph",
    response_model=ExposureGraphResponse,
    tags=["analysis"],
    dependencies=[Depends(verify_api_key)],
)
async def get_scan_graph(scan_id: str) -> ExposureGraphResponse:
    scan = await orchestrator.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return build_exposure_graph(scan)


@router.get(
    "/api/v1/scans/{scan_id}/report",
    tags=["reports"],
    dependencies=[Depends(verify_api_key)],
)
async def get_scan_report(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|sarif|markdown|html)$"),
):
    scan = await orchestrator.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    if format == "sarif":
        return PlainTextResponse(
            export_sarif(scan),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif.json"'},
        )
    if format == "markdown":
        return PlainTextResponse(
            export_markdown(scan),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.md"'},
        )
    if format == "html":
        return PlainTextResponse(
            export_html(scan),
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.html"'},
        )
    return PlainTextResponse(
        export_json(scan),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}.json"'},
    )


@router.get("/api/v1/scans/{scan_id}/stream", tags=["realtime"])
async def stream_scan_sse(scan_id: str) -> StreamingResponse:
    """Server-Sent Events (SSE) stream for live scan updates."""
    scan = await orchestrator.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    async def gen():
        if scan.status.value in {"completed", "failed", "cancelled"}:
            saved_events = event_bus.get_history(scan_id) or await repository.get_events(scan_id)
            for e in saved_events:
                yield f"data: {json.dumps(e.model_dump())}\n\n"
            return
        async for e in event_bus.subscribe(scan_id, replay=True):
            yield f"data: {json.dumps(e.model_dump())}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.websocket("/ws/scans/{scan_id}")
async def scan_websocket(websocket: WebSocket, scan_id: str) -> None:
    """Real-time WebSocket stream pushing live phase, scanner, surface, and finding events."""
    await websocket.accept()
    try:
        scan = await orchestrator.get_scan(scan_id)
        if not scan:
            await websocket.send_json({"type": "error", "message": "Scan not found."})
            await websocket.close(code=1008)
            return

        # If scan already completed, replay stored history and close cleanly
        if scan.status.value in {"completed", "failed", "cancelled"}:
            saved = event_bus.get_history(scan_id) or await repository.get_events(scan_id)
            for event in saved:
                await websocket.send_json(event.model_dump())
            await websocket.close()
            return

        async for event in event_bus.subscribe(scan_id, replay=True):
            await websocket.send_json(event.model_dump())
    except WebSocketDisconnect:
        return
    except Exception:
        try:
            await websocket.close()
        except Exception:
            pass
