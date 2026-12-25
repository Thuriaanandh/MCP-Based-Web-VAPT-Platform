"""Normalized Pydantic schemas for scans, findings, events, and graphs."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ScanProfile(str, Enum):
    QUICK = "quick"        # TLS, headers, cookies, CORS, tech
    STANDARD = "standard"  # Quick + crawler + exposure checks
    FULL = "full"          # Standard with deeper crawl limits


PROFILE_SCANNERS: dict[ScanProfile, list[str]] = {
    ScanProfile.QUICK: ["tls", "headers", "cookies", "cors", "tech"],
    ScanProfile.STANDARD: ["tls", "headers", "cookies", "cors", "tech", "crawler", "exposure"],
    ScanProfile.FULL: ["tls", "headers", "cookies", "cors", "tech", "crawler", "exposure"],
}


class Finding(BaseModel):
    """Normalized, defensible security finding."""

    id: str
    rule_id: str
    title: str
    severity: Severity
    confidence: str = "high"  # high | medium | low
    category: str             # headers | tls | cors | cookies | exposure | crawl | tech
    scanner: str
    url: str
    description: str
    evidence: str = ""
    remediation: str = ""
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    detected_at: str = Field(default_factory=utc_now_iso)


class ScannerProgress(BaseModel):
    name: str
    label: str
    status: str = "pending"  # pending | running | completed | skipped | error
    findings_count: int = 0
    duration_ms: int = 0
    message: str = ""


class ScanEvent(BaseModel):
    """Real-time event streamed over WebSocket and SSE."""

    scan_id: str
    type: str  # scan_started | phase | scanner_update | finding | surface | log | scan_completed | scan_failed | scan_cancelled
    timestamp: str = Field(default_factory=utc_now_iso)
    message: str = ""
    progress: int = 0
    payload: Dict[str, Any] = Field(default_factory=dict)


class ScanCreateRequest(BaseModel):
    target_url: str = Field(..., min_length=3, max_length=2048)
    profile: ScanProfile = ScanProfile.STANDARD
    authorized: bool = Field(
        default=False,
        description="Explicit confirmation that you are authorized to assess this target.",
    )
    max_pages: Optional[int] = Field(default=None, ge=1, le=50)
    scanners: Optional[List[str]] = None


class ScanSummary(BaseModel):
    scan_id: str
    target_url: str
    profile: ScanProfile
    status: ScanStatus
    progress: int = 0
    risk_score: int = 0
    risk_grade: str = "A"
    total_findings: int = 0
    severity_counts: Dict[str, int] = Field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    started_at: str = Field(default_factory=utc_now_iso)
    completed_at: Optional[str] = None
    duration_ms: Optional[int] = None
    error: Optional[str] = None


class ScanDetail(ScanSummary):
    scanners: List[ScannerProgress] = Field(default_factory=list)
    technologies: List[Dict[str, Any]] = Field(default_factory=list)
    discovered_urls: List[str] = Field(default_factory=list)
    forms: List[Dict[str, Any]] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphNode(BaseModel):
    id: str
    label: str
    type: str  # target | host | technology | endpoint | form | finding | owasp
    severity: Optional[str] = None
    score: float = 0.0
    details: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str


class ExposureGraphResponse(BaseModel):
    scan_id: str
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    stats: Dict[str, Any] = Field(default_factory=dict)
