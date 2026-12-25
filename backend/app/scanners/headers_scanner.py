"""HTTP security headers & information-leak header auditor."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models.scan import Severity
from .base import ScannerContext, make_finding

LEAKING_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-runtime",
)


class HeadersScanner:
    name = "headers"
    label = "Security Headers"
    description = "Audits CSP, HSTS, clickjacking, MIME-sniffing, referrer, permissions, cross-origin isolation, and version-leaking headers."

    async def run(self, ctx: ScannerContext) -> int:
        resp = ctx.initial_response
        if resp is None:
            resp = await ctx.client.get(ctx.target_url)
            ctx.initial_response = resp

        headers = {k.lower(): v for k, v in resp.headers.items()}
        url = str(resp.url)
        is_https = urlparse(url).scheme.lower() == "https"
        count = 0

        # 1. Content-Security-Policy
        csp = headers.get("content-security-policy")
        if not csp:
            f = make_finding(
                rule_id="HDR-001",
                title="Missing Content-Security-Policy (CSP) Header",
                severity=Severity.MEDIUM,
                category="headers",
                scanner=self.name,
                url=url,
                description="No Content-Security-Policy header is set, increasing exposure to cross-site scripting (XSS) and unauthorized resource loading.",
                evidence="Header 'Content-Security-Policy' not present.",
                remediation="Deploy a strict CSP using nonces/hashes (e.g., default-src 'self'; object-src 'none'; frame-ancestors 'none').",
                cwe_id="CWE-693",
                owasp_category="A05:2021 - Security Misconfiguration",
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
            )
            if await ctx.emit_finding(f):
                count += 1
        else:
            weak_directives = []
            low = csp.lower()
            if "'unsafe-inline'" in low and "nonce-" not in low:
                weak_directives.append("'unsafe-inline'")
            if "'unsafe-eval'" in low:
                weak_directives.append("'unsafe-eval'")
            if "script-src *" in low or "default-src *" in low:
                weak_directives.append("wildcard source '*'")
            if weak_directives:
                f = make_finding(
                    rule_id="HDR-002",
                    title="Weak Content-Security-Policy Directives",
                    severity=Severity.MEDIUM,
                    category="headers",
                    scanner=self.name,
                    url=url,
                    description="The CSP header permits permissive directives that substantially weaken XSS mitigation.",
                    evidence=f"Found {', '.join(weak_directives)} in CSP: {csp[:300]}",
                    remediation="Replace unsafe-inline/unsafe-eval and wildcards with cryptographic nonces or hashes.",
                    cwe_id="CWE-693",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
                if await ctx.emit_finding(f):
                    count += 1

        # 2. Strict-Transport-Security (HTTPS)
        hsts = headers.get("strict-transport-security")
        if is_https and not hsts:
            f = make_finding(
                rule_id="HDR-003",
                title="Missing Strict-Transport-Security (HSTS) Header",
                severity=Severity.MEDIUM,
                category="headers",
                scanner=self.name,
                url=url,
                description="Without HSTS, browsers may fall back to plaintext HTTP on initial visits, enabling SSL-stripping attacks.",
                evidence="Header 'Strict-Transport-Security' not present.",
                remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' (and consider preload).",
                cwe_id="CWE-319",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1
        elif is_https and hsts and "max-age=0" in hsts.lower():
            f = make_finding(
                rule_id="HDR-004",
                title="HSTS Disabled (max-age=0)",
                severity=Severity.MEDIUM,
                category="headers",
                scanner=self.name,
                url=url,
                description="HSTS is configured with max-age=0, effectively disabling HTTPS pinning.",
                evidence=f"Strict-Transport-Security: {hsts}",
                remediation="Set max-age to at least 31536000 (1 year).",
                cwe_id="CWE-319",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # 3. Clickjacking protection
        xfo = headers.get("x-frame-options")
        has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
        if not xfo and not has_frame_ancestors:
            f = make_finding(
                rule_id="HDR-005",
                title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                severity=Severity.LOW,
                category="headers",
                scanner=self.name,
                url=url,
                description="Neither X-Frame-Options nor CSP frame-ancestors is configured, allowing framing in third-party pages.",
                evidence="Missing both 'X-Frame-Options' and CSP 'frame-ancestors'.",
                remediation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP 'frame-ancestors 'none''.",
                cwe_id="CWE-1021",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # 4. X-Content-Type-Options
        xcto = headers.get("x-content-type-options", "").lower()
        if xcto != "nosniff":
            f = make_finding(
                rule_id="HDR-006",
                title="Missing X-Content-Type-Options: nosniff",
                severity=Severity.LOW,
                category="headers",
                scanner=self.name,
                url=url,
                description="Browsers may MIME-sniff responses away from the declared Content-Type.",
                evidence=f"X-Content-Type-Options: {xcto or '<missing>'}",
                remediation="Add 'X-Content-Type-Options: nosniff' to all responses.",
                cwe_id="CWE-16",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # 5. Referrer-Policy
        if "referrer-policy" not in headers:
            f = make_finding(
                rule_id="HDR-007",
                title="Missing Referrer-Policy Header",
                severity=Severity.LOW,
                category="headers",
                scanner=self.name,
                url=url,
                description="No Referrer-Policy is set; full URLs (potentially containing tokens/IDs) may leak in Referer headers.",
                evidence="Header 'Referrer-Policy' not present.",
                remediation="Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                cwe_id="CWE-200",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # 6. Permissions-Policy
        if "permissions-policy" not in headers:
            f = make_finding(
                rule_id="HDR-008",
                title="Missing Permissions-Policy Header",
                severity=Severity.INFO,
                category="headers",
                scanner=self.name,
                url=url,
                description="Permissions-Policy is absent, so sensitive browser features (camera, microphone, geolocation) are not explicitly restricted.",
                evidence="Header 'Permissions-Policy' not present.",
                remediation="Add 'Permissions-Policy: camera=(), microphone=(), geolocation=()' tailored to app needs.",
                cwe_id="CWE-693",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # 7. Cross-Origin Isolation headers
        if "cross-origin-opener-policy" not in headers:
            f = make_finding(
                rule_id="HDR-009",
                title="Missing Cross-Origin-Opener-Policy (COOP)",
                severity=Severity.INFO,
                category="headers",
                scanner=self.name,
                url=url,
                description="COOP is not configured; cross-origin window references may expose timing or opener-based side channels.",
                evidence="Header 'Cross-Origin-Opener-Policy' not present.",
                remediation="Consider setting 'Cross-Origin-Opener-Policy: same-origin' where third-party popups are not required.",
                cwe_id="CWE-346",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        # 8. Server / Framework version disclosure headers
        leaked = [f"{h}: {headers[h]}" for h in LEAKING_HEADERS if h in headers and headers[h].strip()]
        if leaked:
            f = make_finding(
                rule_id="HDR-010",
                title="Technology / Version Information Disclosed in HTTP Headers",
                severity=Severity.LOW,
                category="headers",
                scanner=self.name,
                url=url,
                description="Response headers reveal server software or framework details useful for targeted reconnaissance.",
                evidence=" | ".join(leaked),
                remediation="Strip or obfuscate Server, X-Powered-By, and X-AspNet-Version headers at the reverse proxy or app server.",
                cwe_id="CWE-200",
                owasp_category="A05:2021 - Security Misconfiguration",
            )
            if await ctx.emit_finding(f):
                count += 1

        return count
