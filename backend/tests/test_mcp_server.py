"""Tests for the real Model Context Protocol (MCP) server tools."""

from __future__ import annotations

import asyncio
import json

import mcp_server


def test_mcp_list_scanners_and_quick_check(local_target_url: str):
    async def run():
        tools = await mcp_server.mcp.list_tools()
        tool_names = {t.name for t in tools}
        assert "run_web_assessment" in tool_names
        assert "quick_check_headers_and_tls" in tool_names
        assert "get_scan_report" in tool_names
        assert "get_exposure_graph" in tool_names

        scanners = json.loads(await mcp_server.list_scanners())
        assert len(scanners) >= 7

        denied = json.loads(await mcp_server.quick_check_headers_and_tls(local_target_url, authorized=False))
        assert "error" in denied

        quick = json.loads(await mcp_server.quick_check_headers_and_tls(local_target_url, authorized=True))
        assert len(quick["findings"]) >= 5

    asyncio.run(run())
