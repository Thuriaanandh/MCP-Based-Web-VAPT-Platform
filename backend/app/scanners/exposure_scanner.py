"""Non-destructive exposure & HTTP method misconfiguration checks."""

from __future__ import annotations

from urllib.parse import urljoin

from ..models.scan import Severity
from .base import ScannerContext, make_finding

# Benign metadata & common accidental-exposure probes (never dumps secret contents)
EXPOSURE_PROBES: list[tuple[str, str, str, Severity, str, str]] = [
    (
        "/.git/HEAD",
        "ref: refs/",
        "EXP-001",
        Severity.HIGH,
        "Exposed Git Repository Metadata (/.git/HEAD)",
        "Block access to /.git/ at the web server and rotate any secrets that may have been exposed in commit history.",
    ),
    (
        "/.env",
        "=",
        "EXP-002",
        Severity.CRITICAL,
        "Potentially Exposed Environment Configuration (/.env)",
        "Remove .env files from web roots immediately, restrict dotfile access, and rotate all credentials/tokens.",
    ),
    (
        "/openapi.json",
        '"openapi"',
        "EXP-003",
        Severity.INFO,
        "OpenAPI Specification Publicly Accessible",
        "Confirm whether public API documentation is intentional; restrict internal specs to authenticated environments.",
    ),
    (
        "/swagger.json",
        '"swagger"',
        "EXP-004",
        Severity.INFO,
        "Swagger Specification Publicly Accessible",
        "Ensure internal API endpoints are not unintentionally documented on public origins.",
    ),
    (
        "/actuator/env",
        "propertysources",
        "EXP-005",
        Severity.HIGH,
        "Spring Boot Actuator /env Endpoint Exposed",
        "Disable or restrict Spring Boot Actuator diagnostic endpoints to internal networks with authentication.",
    ),
    (
        "/server-status",
        "apache server status",
        "EXP-006",
        Severity.MEDIUM,
        "Apache /server-status Page Exposed",
        "Restrict mod_status to localhost or internal monitoring networks.",
    ),
]


class ExposureScanner:
    name = "exposure"
    label = "Exposure & Methods"
    description = "Checks for accidentally exposed metadata files/endpoints, missing security.txt, and dangerous HTTP methods (TRACE/PUT/DELETE)."

    async def run(self, ctx: ScannerContext) -> int:
        count = 0
        base = ctx.target_url.rstrip("/") + "/"

        # 1. Check security.txt (RFC 9116 best practice)
        has_security_txt = False
        for path in ("/.well-known/security.txt", "/security.txt"):
            try:
                r = await ctx.client.get(urljoin(base, path))
                if r.status_code == 200 and "contact:" in r.text[:2000].lower():
                    has_security_txt = True
                    await ctx.on_surface("metadata", {"security_txt": urljoin(base, path)})
                    break
            except Exception:
                continue

        if not has_security_txt:
            f = make_finding(
                rule_id="EXP-000",
                title="Missing /.well-known/security.txt (RFC 9116)",
                severity=Severity.INFO,
                category="exposure",
                scanner=self.name,
                url=urljoin(base, "/.well-known/security.txt"),
                description="No security.txt file was found to provide researchers with a vulnerability disclosure contact.",
                evidence="Checked /.well-known/security.txt and /security.txt.",
                remediation="Publish /.well-known/security.txt with Contact and Expires fields.",
                cwe_id="CWE-1059",
                owasp_category="A05:2021 - Security Misconfiguration",
                references=["https://securitytxt.org/"],
            )
            if await ctx.emit_finding(f):
                count += 1

        # 2. Check common accidental exposures with signature validation (no secret exfiltration)
        for path, marker, rule_id, severity, title, remediation in EXPOSURE_PROBES:
            probe_url = urljoin(base, path)
            try:
                r = await ctx.client.get(probe_url)
            except Exception:
                continue

            if r.status_code != 200:
                continue

            ctype = r.headers.get("content-type", "").lower()
            sample = r.text[:1024]
            # Ignore SPA catch-all HTML fallback pages for non-HTML probes
            if "text/html" in ctype and path != "/server-status":
                continue

            if marker.lower() in sample.lower():
                f = make_finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    confidence="high",
                    category="exposure",
                    scanner=self.name,
                    url=probe_url,
                    description=f"The path '{path}' returned HTTP 200 matching the expected signature for this resource.",
                    evidence=f"HTTP {r.status_code}, Content-Type: {ctype or 'unknown'} (content redacted for safety)",
                    remediation=remediation,
                    cwe_id="CWE-538" if rule_id in {"EXP-001", "EXP-002"} else "CWE-200",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
                if await ctx.emit_finding(f):
                    count += 1

        # 3. Check OPTIONS Allow header for risky HTTP methods
        try:
            opt = await ctx.client.options(ctx.target_url)
            allow = opt.headers.get("allow", "")
            allowed_methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
            risky = sorted(allowed_methods & {"TRACE", "TRACK", "PUT", "DELETE"})
            if risky:
                f = make_finding(
                    rule_id="EXP-007",
                    title=f"Potentially Risky HTTP Methods Advertised ({', '.join(risky)})",
                    severity=Severity.LOW,
                    confidence="medium",
                    category="exposure",
                    scanner=self.name,
                    url=ctx.target_url,
                    description="The server advertises state-changing or diagnostic HTTP methods in the Allow header.",
                    evidence=f"OPTIONS Allow: {allow}",
                    remediation="Disable TRACE/TRACK globally and enforce authentication on PUT/DELETE endpoints.",
                    cwe_id="CWE-749",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
                if await ctx.emit_finding(f):
                    count += 1
        except Exception:
            pass

        return count
