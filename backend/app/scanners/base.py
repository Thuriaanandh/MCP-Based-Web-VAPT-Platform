"""Scanner interfaces and shared assessment context."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Protocol

import httpx

from ..models.scan import Finding, Severity


FindingCallback = Callable[[Finding], Awaitable[None]]
SurfaceCallback = Callable[[str, Dict[str, Any]], Awaitable[None]]


def make_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    category: str,
    scanner: str,
    url: str,
    description: str,
    evidence: str = "",
    remediation: str = "",
    confidence: str = "high",
    cwe_id: Optional[str] = None,
    owasp_category: Optional[str] = None,
    references: Optional[List[str]] = None,
) -> Finding:
    return Finding(
        id=f"f-{uuid.uuid4().hex[:10]}",
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        category=category,
        scanner=scanner,
        url=url,
        description=description,
        evidence=evidence[:1000],
        remediation=remediation,
        cwe_id=cwe_id,
        owasp_category=owasp_category,
        references=references or [],
    )


@dataclass
class ScannerContext:
    """Shared context passed to every scanner during a scan run."""

    scan_id: str
    target_url: str
    client: httpx.AsyncClient
    max_pages: int
    max_depth: int
    on_finding: FindingCallback
    on_surface: SurfaceCallback
    initial_response: Optional[httpx.Response] = None
    discovered_urls: List[str] = field(default_factory=list)
    technologies: List[Dict[str, Any]] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    tls_info: Dict[str, Any] = field(default_factory=dict)
    _seen_keys: set[tuple[str, str]] = field(default_factory=set)

    async def emit_finding(self, finding: Finding) -> bool:
        """Deduplicate by (rule_id, url) and broadcast immediately."""
        key = (finding.rule_id, finding.url)
        if key in self._seen_keys:
            return False
        self._seen_keys.add(key)
        await self.on_finding(finding)
        return True


class BaseScanner(Protocol):
    name: str
    label: str
    description: str

    async def run(self, ctx: ScannerContext) -> int:
        """Execute checks, emit findings via ctx.emit_finding, return count emitted."""
        ...
