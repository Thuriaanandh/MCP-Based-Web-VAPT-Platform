"""Tests covering all built-in defensive scanners and SSRF guard."""

from __future__ import annotations

import asyncio
import httpx
import pytest

from app.core.security import TargetValidationError, normalize_and_validate_target
from app.scanners import SCANNER_REGISTRY, ScannerContext


def test_ssrf_blocks_metadata_and_bad_schemes():
    with pytest.raises(TargetValidationError):
        normalize_and_validate_target("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(TargetValidationError):
        normalize_and_validate_target("file:///etc/passwd")
    with pytest.raises(TargetValidationError):
        normalize_and_validate_target("http://user:pass@example.com")
    with pytest.raises(TargetValidationError):
        normalize_and_validate_target("http://127.0.0.1:8000/", allow_private=False)


def test_all_scanners_detect_real_misconfigurations(local_target_url: str):
    async def run():
        findings = []
        surfaces = []

        async def on_finding(f):
            findings.append(f)

        async def on_surface(kind, data):
            surfaces.append((kind, data))

        async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
            initial = await client.get(local_target_url)
            ctx = ScannerContext(
                scan_id="test-scan",
                target_url=local_target_url,
                client=client,
                max_pages=10,
                max_depth=2,
                on_finding=on_finding,
                on_surface=on_surface,
                initial_response=initial,
            )
            for name in ("tls", "headers", "cors", "cookies", "tech", "crawler", "exposure"):
                await SCANNER_REGISTRY[name].run(ctx)

        return findings, ctx

    findings, ctx = asyncio.run(run())
    rule_ids = {f.rule_id for f in findings}

    assert "TLS-001" in rule_ids      # Plaintext HTTP
    assert "HDR-001" in rule_ids      # Missing CSP
    assert "HDR-005" in rule_ids      # Missing X-Frame-Options
    assert "HDR-010" in rule_ids      # Server / X-Powered-By leak
    assert "CORS-001" in rule_ids     # Reflected origin + credentials
    assert "CORS-005" in rule_ids     # null origin trust
    assert "CKI-002" in rule_ids      # Cookie missing HttpOnly
    assert "CKI-003" in rule_ids      # Cookie missing SameSite
    assert "TECH-001" in rule_ids     # Tech fingerprinted
    assert "CRAWL-001" in rule_ids    # POST form without CSRF token
    assert "CRAWL-002" in rule_ids    # Password form over HTTP
    assert "EXP-002" in rule_ids      # Exposed .env signature
    assert "EXP-007" in rule_ids      # Risky OPTIONS methods (TRACE/PUT)
    assert len(ctx.discovered_urls) >= 2
    assert any(t["name"] == "Apache HTTP Server" for t in ctx.technologies)
    # Verify secret redaction in cookie evidence
    for f in findings:
        if f.category == "cookies":
            assert "abc123" not in f.evidence
            assert "<REDACTED>" in f.evidence
