"""Passive technology fingerprinter from HTTP headers, cookies, and HTML."""

from __future__ import annotations

import re

from ..models.scan import Severity
from .base import ScannerContext, make_finding

TECH_HEADER_PATTERNS: list[tuple[str, str, str]] = [
    ("server", r"(nginx)(?:/([\d.]+))?", "Nginx"),
    ("server", r"(apache)(?:/([\d.]+))?", "Apache HTTP Server"),
    ("server", r"(cloudflare)", "Cloudflare"),
    ("server", r"(microsoft-iis)(?:/([\d.]+))?", "Microsoft IIS"),
    ("server", r"(uvicorn)", "Uvicorn"),
    ("server", r"(gunicorn)(?:/([\d.]+))?", "Gunicorn"),
    ("server", r"(werkzeug)(?:/([\d.]+))?", "Werkzeug"),
    ("x-powered-by", r"(express)", "Express.js"),
    ("x-powered-by", r"(php)(?:/([\d.]+))?", "PHP"),
    ("x-powered-by", r"(asp\.net)", "ASP.NET"),
    ("x-powered-by", r"(next\.js)(?:\s*([\d.]+))?", "Next.js"),
]

HTML_PATTERNS: list[tuple[str, str, str]] = [
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', "Generator", "cms"),
    (r"wp-content/", "WordPress", "cms"),
    (r"__NEXT_DATA__", "Next.js", "framework"),
    (r"react(?:-dom)?(?:\.production)?\.min\.js|data-reactroot", "React", "frontend"),
    (r"vue(?:\.runtime)?(?:\.min)?\.js|data-v-[a-f0-9]+", "Vue.js", "frontend"),
    (r"ng-version=[\"']([\d.]+)", "Angular", "frontend"),
    (r"jquery(?:-([\d.]+))?(?:\.min)?\.js", "jQuery", "library"),
    (r"bootstrap(?:-([\d.]+))?(?:\.min)?\.(?:css|js)", "Bootstrap", "library"),
]


class TechScanner:
    name = "tech"
    label = "Tech Fingerprint"
    description = "Passively identifies servers, frameworks, CMSs, CDNs, and frontend libraries from headers and HTML."

    async def run(self, ctx: ScannerContext) -> int:
        resp = ctx.initial_response
        if resp is None:
            resp = await ctx.client.get(ctx.target_url)
            ctx.initial_response = resp

        headers = {k.lower(): v for k, v in resp.headers.items()}
        found: dict[str, dict] = {}
        count = 0

        for hname, pattern, label in TECH_HEADER_PATTERNS:
            val = headers.get(hname, "")
            if not val:
                continue
            m = re.search(pattern, val, re.IGNORECASE)
            if m:
                version = m.group(2) if m.lastindex and m.lastindex >= 2 and m.group(2) else None
                found[label] = {"name": label, "version": version, "source": f"header:{hname}", "category": "server"}

        body = resp.text[:200_000]
        for pattern, label, category in HTML_PATTERNS:
            m = re.search(pattern, body, re.IGNORECASE)
            if m:
                version = m.group(1) if m.lastindex and m.lastindex >= 1 and m.group(1) else None
                name = version if label == "Generator" and version else label
                if name and name not in found:
                    found[name] = {
                        "name": name,
                        "version": None if label == "Generator" else version,
                        "source": "html",
                        "category": category,
                    }

        tech_list = list(found.values())
        ctx.technologies = tech_list
        if tech_list:
            await ctx.on_surface("technologies", {"items": tech_list})
            summary = ", ".join(
                f"{t['name']} {t['version']}".strip() if t.get("version") else t["name"]
                for t in tech_list
            )
            f = make_finding(
                rule_id="TECH-001",
                title=f"Technology Stack Fingerprinted ({len(tech_list)} detected)",
                severity=Severity.INFO,
                category="tech",
                scanner=self.name,
                url=str(resp.url),
                description="Passive fingerprinting identified technologies running on the target. Track these versions against vendor security advisories.",
                evidence=summary,
                remediation="Minimize unnecessary version banners and maintain an accurate SBOM/patch inventory.",
                cwe_id="CWE-200",
                owasp_category="A06:2021 - Vulnerable and Outdated Components",
            )
            if await ctx.emit_finding(f):
                count += 1

        return count
