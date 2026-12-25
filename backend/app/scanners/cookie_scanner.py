"""Cookie & session security flag analyzer."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ..models.scan import Severity
from .base import ScannerContext, make_finding

SESSION_COOKIE_HINTS = ("session", "sess", "phpsessid", "jsessionid", "sid", "auth", "token", "jwt", "csrf")


class CookieScanner:
    name = "cookies"
    label = "Cookies & Sessions"
    description = "Audits Set-Cookie headers for Secure, HttpOnly, SameSite, and overly broad scoping."

    async def run(self, ctx: ScannerContext) -> int:
        resp = ctx.initial_response
        if resp is None:
            resp = await ctx.client.get(ctx.target_url)
            ctx.initial_response = resp

        raw_cookies = resp.headers.get_list("set-cookie")
        if not raw_cookies:
            return 0

        url = str(resp.url)
        is_https = urlparse(url).scheme.lower() == "https"
        count = 0

        for raw in raw_cookies:
            name = raw.split("=", 1)[0].strip()
            low = raw.lower()
            parts = [p.strip().lower() for p in raw.split(";")[1:]]
            attr_set = {p.split("=", 1)[0].strip() for p in parts}
            is_session_like = any(hint in name.lower() for hint in SESSION_COOKIE_HINTS)

            if is_https and "secure" not in attr_set:
                f = make_finding(
                    rule_id="CKI-001",
                    title=f"Cookie '{name}' Missing Secure Attribute",
                    severity=Severity.MEDIUM if is_session_like else Severity.LOW,
                    category="cookies",
                    scanner=self.name,
                    url=url,
                    description=f"Cookie '{name}' lacks the Secure flag and could be transmitted over unencrypted HTTP.",
                    evidence=f"Set-Cookie: {self._redact(raw)}",
                    remediation="Append the Secure attribute to all cookies served over HTTPS.",
                    cwe_id="CWE-614",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
                if await ctx.emit_finding(f):
                    count += 1

            if "httponly" not in attr_set:
                f = make_finding(
                    rule_id="CKI-002",
                    title=f"Cookie '{name}' Missing HttpOnly Attribute",
                    severity=Severity.MEDIUM if is_session_like else Severity.LOW,
                    category="cookies",
                    scanner=self.name,
                    url=url,
                    description=f"Cookie '{name}' is readable by client-side JavaScript, increasing session theft impact if XSS occurs.",
                    evidence=f"Set-Cookie: {self._redact(raw)}",
                    remediation="Add HttpOnly to session and authentication cookies.",
                    cwe_id="CWE-1004",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
                if await ctx.emit_finding(f):
                    count += 1

            samesite_match = re.search(r"samesite\s*=\s*([a-z]+)", low)
            if not samesite_match:
                f = make_finding(
                    rule_id="CKI-003",
                    title=f"Cookie '{name}' Missing SameSite Attribute",
                    severity=Severity.LOW,
                    category="cookies",
                    scanner=self.name,
                    url=url,
                    description=f"Cookie '{name}' does not declare SameSite explicitly, weakening CSRF defense across older browsers.",
                    evidence=f"Set-Cookie: {self._redact(raw)}",
                    remediation="Set SameSite=Lax (default) or SameSite=Strict for state-changing session cookies.",
                    cwe_id="CWE-352",
                    owasp_category="A01:2021 - Broken Access Control",
                )
                if await ctx.emit_finding(f):
                    count += 1
            elif samesite_match.group(1) == "none" and "secure" not in attr_set:
                f = make_finding(
                    rule_id="CKI-004",
                    title=f"Cookie '{name}' Uses SameSite=None Without Secure",
                    severity=Severity.MEDIUM,
                    category="cookies",
                    scanner=self.name,
                    url=url,
                    description="SameSite=None cookies require the Secure flag; otherwise they are rejected or exposed to cross-site HTTP.",
                    evidence=f"Set-Cookie: {self._redact(raw)}",
                    remediation="Add Secure or switch SameSite to Lax/Strict.",
                    cwe_id="CWE-614",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
                if await ctx.emit_finding(f):
                    count += 1

        return count

    @staticmethod
    def _redact(raw_cookie: str) -> str:
        """Keep cookie name and attributes while redacting the actual cookie value."""
        if "=" not in raw_cookie:
            return raw_cookie
        first, *rest = raw_cookie.split(";")
        name = first.split("=", 1)[0].strip()
        attrs = "; ".join(p.strip() for p in rest)
        return f"{name}=<REDACTED>{('; ' + attrs) if attrs else ''}"
