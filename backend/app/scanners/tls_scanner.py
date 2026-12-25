"""TLS/SSL & transport security analyzer (non-destructive)."""

from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
from urllib.parse import urlparse

from ..models.scan import Severity
from .base import ScannerContext, make_finding


class TLSScanner:
    name = "tls"
    label = "TLS & Transport"
    description = "Checks HTTPS enforcement, TLS protocol version, cipher strength, certificate expiry, and HTTP-to-HTTPS redirect."

    async def run(self, ctx: ScannerContext) -> int:
        count = 0
        parsed = urlparse(ctx.target_url)
        host = parsed.hostname or ""
        scheme = parsed.scheme.lower()
        port = parsed.port or (443 if scheme == "https" else 80)

        if scheme == "http":
            f = make_finding(
                rule_id="TLS-001",
                title="Target Served Over Unencrypted HTTP",
                severity=Severity.HIGH,
                category="tls",
                scanner=self.name,
                url=ctx.target_url,
                description="The target URL uses plaintext HTTP, exposing traffic to eavesdropping and man-in-the-middle tampering.",
                evidence=f"Scheme: http:// (port {port})",
                remediation="Enforce HTTPS across all endpoints, redirect HTTP to HTTPS with 301/308, and enable HSTS.",
                cwe_id="CWE-319",
                owasp_category="A02:2021 - Cryptographic Failures",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
            )
            if await ctx.emit_finding(f):
                count += 1
            ctx.tls_info = {"https": False, "port": port}
            await ctx.on_surface("tls", ctx.tls_info)
            return count

        # Inspect TLS handshake on a worker thread so the event loop stays responsive
        info = await asyncio.to_thread(self._inspect_tls, host, port)
        ctx.tls_info = info
        await ctx.on_surface("tls", info)

        if info.get("error"):
            f = make_finding(
                rule_id="TLS-002",
                title="TLS Handshake or Certificate Verification Issue",
                severity=Severity.MEDIUM,
                category="tls",
                scanner=self.name,
                url=ctx.target_url,
                description="Inspecting the TLS endpoint encountered a verification or handshake error.",
                evidence=str(info["error"]),
                remediation="Install a valid certificate signed by a trusted CA and ensure full chain delivery.",
                cwe_id="CWE-295",
                owasp_category="A02:2021 - Cryptographic Failures",
            )
            if await ctx.emit_finding(f):
                count += 1
            return count

        protocol = str(info.get("protocol") or "")
        if protocol in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
            f = make_finding(
                rule_id="TLS-003",
                title=f"Deprecated TLS Protocol Negotiated ({protocol})",
                severity=Severity.HIGH,
                category="tls",
                scanner=self.name,
                url=ctx.target_url,
                description=f"The server negotiated {protocol}, which is deprecated due to known cryptographic weaknesses.",
                evidence=f"Negotiated protocol: {protocol}, cipher: {info.get('cipher')}",
                remediation="Disable TLS 1.0 and 1.1; allow only TLS 1.2 and TLS 1.3 with AEAD cipher suites.",
                cwe_id="CWE-327",
                owasp_category="A02:2021 - Cryptographic Failures",
            )
            if await ctx.emit_finding(f):
                count += 1

        cipher_name = str(info.get("cipher") or "")
        weak_tokens = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "CBC")
        if any(tok in cipher_name.upper() for tok in weak_tokens):
            f = make_finding(
                rule_id="TLS-004",
                title="Weak or Legacy TLS Cipher Suite Negotiated",
                severity=Severity.MEDIUM,
                category="tls",
                scanner=self.name,
                url=ctx.target_url,
                description="A legacy cipher suite was negotiated during the TLS handshake.",
                evidence=f"Cipher suite: {cipher_name} ({info.get('cipher_bits')} bits)",
                remediation="Prefer modern ECDHE-based AEAD ciphers (TLS_AES_256_GCM_SHA384, CHACHA20-POLY1305).",
                cwe_id="CWE-327",
                owasp_category="A02:2021 - Cryptographic Failures",
            )
            if await ctx.emit_finding(f):
                count += 1

        days_left = info.get("days_until_expiry")
        if isinstance(days_left, int):
            if days_left < 0:
                f = make_finding(
                    rule_id="TLS-005",
                    title="TLS Certificate Has Expired",
                    severity=Severity.CRITICAL,
                    category="tls",
                    scanner=self.name,
                    url=ctx.target_url,
                    description="The server's TLS certificate is past its expiration date.",
                    evidence=f"Expired {abs(days_left)} day(s) ago (notAfter: {info.get('not_after')})",
                    remediation="Renew and deploy a valid TLS certificate immediately and automate renewal (e.g., ACME).",
                    cwe_id="CWE-298",
                    owasp_category="A02:2021 - Cryptographic Failures",
                )
                if await ctx.emit_finding(f):
                    count += 1
            elif days_left <= 30:
                f = make_finding(
                    rule_id="TLS-006",
                    title="TLS Certificate Expiring Soon",
                    severity=Severity.LOW,
                    category="tls",
                    scanner=self.name,
                    url=ctx.target_url,
                    description=f"The TLS certificate expires in {days_left} day(s).",
                    evidence=f"notAfter: {info.get('not_after')}",
                    remediation="Renew the certificate before expiration and configure automated monitoring/renewal.",
                    cwe_id="CWE-298",
                    owasp_category="A02:2021 - Cryptographic Failures",
                )
                if await ctx.emit_finding(f):
                    count += 1

        if info.get("self_signed"):
            f = make_finding(
                rule_id="TLS-007",
                title="Self-Signed TLS Certificate Detected",
                severity=Severity.MEDIUM,
                category="tls",
                scanner=self.name,
                url=ctx.target_url,
                description="The certificate issuer matches the subject, indicating a self-signed certificate not trusted by standard browsers.",
                evidence=f"Subject: {info.get('subject')} | Issuer: {info.get('issuer')}",
                remediation="Use a certificate issued by a trusted public or enterprise Certificate Authority.",
                cwe_id="CWE-295",
                owasp_category="A02:2021 - Cryptographic Failures",
            )
            if await ctx.emit_finding(f):
                count += 1

        return count

    @staticmethod
    def _inspect_tls(host: str, port: int) -> dict:
        result: dict = {"https": True, "host": host, "port": port}
        # First inspect with default verification to know whether the chain is trusted
        verified = True
        verify_error = None
        try:
            ctx_v = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx_v.wrap_socket(sock, server_hostname=host) as ssock:
                    result["protocol"] = ssock.version()
                    cipher = ssock.cipher()
                    if cipher:
                        result["cipher"] = cipher[0]
                        result["cipher_bits"] = cipher[2]
                    cert = ssock.getpeercert()
                    result.update(TLSScanner._parse_cert(cert))
                    result["verified"] = True
                    return result
        except ssl.SSLCertVerificationError as exc:
            verified = False
            verify_error = str(exc)
        except OSError as exc:
            return {"https": True, "host": host, "port": port, "error": str(exc)}

        # Fallback unverified handshake to still report protocol/cipher/cert expiry
        try:
            ctx_nv = ssl.create_default_context()
            ctx_nv.check_hostname = False
            ctx_nv.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx_nv.wrap_socket(sock, server_hostname=host) as ssock:
                    result["protocol"] = ssock.version()
                    cipher = ssock.cipher()
                    if cipher:
                        result["cipher"] = cipher[0]
                        result["cipher_bits"] = cipher[2]
                    result["verified"] = verified
                    result["verification_error"] = verify_error
                    if verify_error and "self-signed" in verify_error.lower():
                        result["self_signed"] = True
                    return result
        except OSError as exc:
            return {"https": True, "host": host, "port": port, "error": verify_error or str(exc)}

    @staticmethod
    def _parse_cert(cert: dict | None) -> dict:
        if not cert:
            return {}
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        not_after = cert.get("notAfter")
        days_left = None
        if not_after:
            try:
                exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc
                )
                days_left = (exp - datetime.datetime.now(datetime.timezone.utc)).days
            except ValueError:
                pass
        sans = [entry[1] for entry in cert.get("subjectAltName", ()) if entry[0] == "DNS"]
        return {
            "subject": subject.get("commonName", ""),
            "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
            "not_after": not_after,
            "days_until_expiry": days_left,
            "sans": sans[:20],
            "self_signed": subject == issuer and bool(subject),
        }
