"""End-to-end API, WebSocket real-time streaming, graph, and report export tests."""

from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient

from app.main import create_app


def test_realtime_scan_websocket_graph_and_exports(local_target_url: str):
    app = create_app()
    with TestClient(app) as client:
        # Health & scanners
        assert client.get("/health").status_code == 200
        scanners = client.get("/api/v1/scanners").json()["scanners"]
        assert len(scanners) >= 7

        # Authorization gate enforced
        bad = client.post(
            "/api/v1/scans",
            json={"target_url": local_target_url, "profile": "standard", "authorized": False},
        )
        assert bad.status_code == 400

        # Start authorized scan
        resp = client.post(
            "/api/v1/scans",
            json={"target_url": local_target_url, "profile": "standard", "authorized": True},
        )
        assert resp.status_code == 201
        scan_id = resp.json()["scan_id"]

        # Consume live WebSocket events until completion
        ws_events = []
        with client.websocket_connect(f"/ws/scans/{scan_id}") as ws:
            for _ in range(200):
                try:
                    msg = ws.receive_json()
                except Exception:
                    break
                ws_events.append(msg)
                if msg.get("type") in {"scan_completed", "scan_failed", "scan_cancelled"}:
                    break

        event_types = {e["type"] for e in ws_events}
        assert "scan_started" in event_types
        assert "finding" in event_types
        assert "scan_completed" in event_types

        # Fetch completed scan detail
        detail = None
        for _ in range(20):
            r = client.get(f"/api/v1/scans/{scan_id}")
            assert r.status_code == 200
            detail = r.json()
            if detail["status"] == "completed":
                break
            time.sleep(0.1)
        assert detail["status"] == "completed"
        assert detail["total_findings"] >= 10

        # Exposure graph
        graph = client.get(f"/api/v1/scans/{scan_id}/graph")
        assert graph.status_code == 200
        gdata = graph.json()
        assert gdata["stats"]["finding_nodes"] >= 10
        assert gdata["stats"]["owasp_categories"] >= 2

        # All report formats
        sarif_resp = client.get(f"/api/v1/scans/{scan_id}/report?format=sarif")
        assert sarif_resp.status_code == 200
        sarif = json.loads(sarif_resp.text)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 10

        html_resp = client.get(f"/api/v1/scans/{scan_id}/report?format=html")
        assert html_resp.status_code == 200
        assert "MCP-Based Web VAPT Report" in html_resp.text

        md_resp = client.get(f"/api/v1/scans/{scan_id}/report?format=markdown")
        assert md_resp.status_code == 200
        assert "# Web Security Assessment Report" in md_resp.text

        # Delete scan cleanup
        assert client.delete(f"/api/v1/scans/{scan_id}").status_code == 200
