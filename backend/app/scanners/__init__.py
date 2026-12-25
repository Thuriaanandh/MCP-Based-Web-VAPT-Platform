"""Registry of built-in defensive web security scanners."""

from __future__ import annotations

from .base import BaseScanner, ScannerContext, make_finding
from .cookie_scanner import CookieScanner
from .cors_scanner import CORSScanner
from .crawler_scanner import CrawlerScanner
from .exposure_scanner import ExposureScanner
from .headers_scanner import HeadersScanner
from .tech_scanner import TechScanner
from .tls_scanner import TLSScanner

SCANNER_REGISTRY: dict[str, BaseScanner] = {
    s.name: s
    for s in [
        TLSScanner(),
        HeadersScanner(),
        CORSScanner(),
        CookieScanner(),
        TechScanner(),
        CrawlerScanner(),
        ExposureScanner(),
    ]
}


def list_scanners() -> list[dict]:
    return [
        {"name": s.name, "label": s.label, "description": s.description}
        for s in SCANNER_REGISTRY.values()
    ]


__all__ = ["SCANNER_REGISTRY", "list_scanners", "BaseScanner", "ScannerContext", "make_finding"]
