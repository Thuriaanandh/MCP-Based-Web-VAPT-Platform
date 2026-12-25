"""CORS & cross-origin policy misconfiguration auditor (benign Origin probes)."""

from __future__ import annotations

from ..models.scan import Severity
from .base import ScannerContext, make_finding

TEST_ORIGIN = "https://audit-check.invalid"


class CORSScanner:
    name = "cors"
    label = "CORS Policy"
    description = "Probes cross-origin policies using benign Origin headers to detect arbitrary reflection, null trust, and wildcard+credentials."

    async def run(self, ctx: ScannerContext) -> int:
        count = 0

        # Probe 1: arbitrary benign origin reflection
        resp = await ctx.client.get(ctx.target_url, headers={"Origin": TEST_ORIGIN})
        acao = resp.headers.get("access-control-allow-origin", "").strip()
        acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()

        if acao == TEST_ORIGIN and acac == "true":
            f = make_finding(
                rule_id="CORS-001",
                title="Arbitrary Origin Reflected With Credentials Enabled",
                severity=Severity.HIGH,
                category="cors",
                scanner=self.name,
                url=ctx.target_url,
                description="The server reflects an untrusted Origin header while setting Access-Control-Allow-Credentials: true, allowing cross-origin authenticated reads.",
                evidence=f"Origin: {TEST_ORIGIN} -> ACAO: {acao}, ACAC: {acac}",
                remediation="Validate Origin against a strict exact-match allowlist; never dynamically reflect arbitrary origins with credentials.",
                cwe_id="CWE-942",
                owasp_category="A01:2021 - Broken Access Control",
            )
            if await ctx.emit_finding(f):
                count += 1
        elif acao == TEST_ORIGIN:
            f = make_finding(
                rule_id="CORS-002",
                title="Arbitrary Origin Reflected in CORS Header",
                severity=Severity.MEDIUM,
                category="cors",
                scanner=self.name,
                url=ctx.target_url,
                description="The server echoes any Origin value in Access-Control-Allow-Origin without an allowlist check.",
                evidence=f"Origin: {TEST_ORIGIN} -> ACAO: {acao}",
                remediation="Restrict Access-Control-Allow-Origin to explicitly trusted origins.",
                cwe_id="CWE-942",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1
        elif acao == "*" and acac == "true":
            f = make_finding(
                rule_id="CORS-003",
                title="Wildcard CORS With Allow-Credentials Enabled",
                severity=Severity.HIGH,
                category="cors",
                scanner=self.name,
                url=ctx.target_url,
                description="Combining Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true indicates an insecure CORS configuration.",
                evidence=f"ACAO: {acao}, ACAC: {acac}",
                remediation="Use an explicit origin allowlist when credentials are required.",
                cwe_id="CWE-942",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1
        elif acao == "*":
            f = make_finding(
                rule_id="CORS-004",
                title="Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                severity=Severity.LOW,
                category="cors",
                scanner=self.name,
                url=ctx.target_url,
                description="Any website can read unauthenticated responses from this endpoint via browser scripts.",
                evidence=f"ACAO: {acao}",
                remediation="Keep wildcard CORS only on intentionally public static/API assets; restrict sensitive endpoints.",
                cwe_id="CWE-942",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # Probe 2: null origin trust
        resp_null = await ctx.client.get(ctx.target_url, headers={"Origin": "null"})
        acao_null = resp_null.headers.get("access-control-allow-origin", "").strip().lower()
        acac_null = resp_null.headers.get("access-control-allow-credentials", "").strip().lower()
        if acao_null == "null":
            sev = Severity.HIGH if acac_null == "true" else Severity.MEDIUM
            f = make_finding(
                rule_id="CORS-005",
                title="CORS Trusts 'null' Origin",
                severity=sev,
                category="cors",
                scanner=self.name,
                url=ctx.target_url,
                description="Sandboxed iframes and local HTML files send Origin: null. Trusting it can bypass origin restrictions.",
                evidence=f"Origin: null -> ACAO: {acao_null}, ACAC: {acac_null or 'false'}",
                remediation="Remove 'null' from the CORS origin allowlist.",
                cwe_id="CWE-942",
                owasp_category="A01:2021 - Broken Access Control",
            )
            if await ctx.emit_finding(f):
                count += 1

        return count
