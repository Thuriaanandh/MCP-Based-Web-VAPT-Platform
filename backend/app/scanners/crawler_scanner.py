"""Rate-limited, same-origin passive crawler & HTML form security inspector."""

from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..models.scan import Severity
from .base import ScannerContext, make_finding

CSRF_NAME_HINTS = ("csrf", "xsrf", "token", "authenticity", "nonce", "__requestverificationtoken")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._current_form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif t == "script" and attr.get("src"):
            self.scripts.append(attr["src"])
        elif t == "form":
            self._current_form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "GET").upper(),
                "inputs": [],
                "has_password": False,
                "has_csrf": False,
            }
        elif t == "input" and self._current_form is not None:
            itype = (attr.get("type") or "text").lower()
            iname = attr.get("name") or ""
            self._current_form["inputs"].append({"name": iname, "type": itype, "autocomplete": attr.get("autocomplete", "")})
            if itype == "password":
                self._current_form["has_password"] = True
            if itype == "hidden" and any(h in iname.lower() for h in CSRF_NAME_HINTS):
                self._current_form["has_csrf"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class CrawlerScanner:
    name = "crawler"
    label = "Surface Crawler"
    description = "Performs a capped, same-origin BFS crawl to map endpoints, scripts, and HTML form security hygiene (CSRF tokens, transport)."

    async def run(self, ctx: ScannerContext) -> int:
        start_url = ctx.target_url
        origin = self._origin(start_url)
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        count = 0

        while queue and len(visited) < ctx.max_pages:
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            ctx.discovered_urls.append(url)
            await ctx.on_surface("url", {"url": url, "depth": depth})

            try:
                if url == start_url and ctx.initial_response is not None:
                    resp = ctx.initial_response
                else:
                    resp = await ctx.client.get(url)
            except Exception:
                continue

            ctype = resp.headers.get("content-type", "").lower()
            if "text/html" not in ctype:
                continue

            parser = _PageParser()
            try:
                parser.feed(resp.text[:250_000])
            except Exception:
                continue

            # Inspect discovered forms (passive hygiene checks only)
            for form in parser.forms:
                action_url = urljoin(url, form["action"] or url)
                record = {
                    "page": url,
                    "action": action_url,
                    "method": form["method"],
                    "has_password": form["has_password"],
                    "has_csrf": form["has_csrf"],
                    "input_count": len(form["inputs"]),
                }
                ctx.forms.append(record)
                await ctx.on_surface("form", record)

                if form["method"] == "POST" and not form["has_csrf"]:
                    f = make_finding(
                        rule_id="CRAWL-001",
                        title="HTML POST Form Without Obvious Anti-CSRF Token",
                        severity=Severity.MEDIUM,
                        confidence="medium",
                        category="crawl",
                        scanner=self.name,
                        url=url,
                        description="A state-changing POST form lacks a hidden CSRF token field. Verify server-side CSRF protection (tokens or SameSite).",
                        evidence=f"Form action='{action_url}', inputs={len(form['inputs'])}",
                        remediation="Include cryptographically random synchronizer tokens on state-changing forms and enforce SameSite cookies.",
                        cwe_id="CWE-352",
                        owasp_category="A01:2021 - Broken Access Control",
                    )
                    if await ctx.emit_finding(f):
                        count += 1

                if form["has_password"] and urlparse(action_url).scheme.lower() == "http":
                    f = make_finding(
                        rule_id="CRAWL-002",
                        title="Password Form Submits Over Plaintext HTTP",
                        severity=Severity.HIGH,
                        category="crawl",
                        scanner=self.name,
                        url=url,
                        description="A login/password form targets an unencrypted http:// URL, exposing credentials in transit.",
                        evidence=f"Form action='{action_url}'",
                        remediation="Serve login pages and form actions exclusively over HTTPS.",
                        cwe_id="CWE-319",
                        owasp_category="A02:2021 - Cryptographic Failures",
                    )
                    if await ctx.emit_finding(f):
                        count += 1

                if form["has_password"] and form["method"] == "GET":
                    f = make_finding(
                        rule_id="CRAWL-003",
                        title="Password Form Uses HTTP GET Method",
                        severity=Severity.HIGH,
                        category="crawl",
                        scanner=self.name,
                        url=url,
                        description="Submitting password fields via GET leaks credentials into URLs, browser history, and proxy/server logs.",
                        evidence=f"Form method=GET action='{action_url}'",
                        remediation="Always use POST over HTTPS for credential submission.",
                        cwe_id="CWE-598",
                        owasp_category="A07:2021 - Identification and Authentication Failures",
                    )
                    if await ctx.emit_finding(f):
                        count += 1

            # Enqueue same-origin links
            if depth < ctx.max_depth:
                for raw_href in parser.links:
                    if raw_href.startswith(("#", "mailto:", "javascript:", "tel:")):
                        continue
                    nxt = urljoin(url, raw_href).split("#", 1)[0]
                    parsed_nxt = urlparse(nxt)
                    if parsed_nxt.scheme in {"http", "https"} and self._origin(nxt) == origin:
                        if nxt not in visited:
                            queue.append((nxt, depth + 1))

        return count

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        p = urlparse(url)
        port = p.port or (443 if p.scheme == "https" else 80)
        return (p.scheme.lower(), (p.hostname or "").lower(), port)
