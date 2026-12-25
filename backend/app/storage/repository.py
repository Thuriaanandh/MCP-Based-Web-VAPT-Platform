"""Async SQLite persistence layer using SQLAlchemy 2.0."""

from __future__ import annotations

import json
from typing import Optional

from sqlalchemy import Column, Integer, String, Text, delete, desc, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import StaticPool

from ..core.config import get_settings
from ..models.scan import Finding, ScanDetail, ScanEvent, ScanProfile, ScanStatus, ScanSummary, ScannerProgress


class Base(DeclarativeBase):
    pass


class ScanRow(Base):
    __tablename__ = "scans"

    scan_id = Column(String(64), primary_key=True)
    target_url = Column(String(2048), nullable=False)
    profile = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False)
    progress = Column(Integer, default=0)
    risk_score = Column(Integer, default=0)
    risk_grade = Column(String(4), default="A")
    total_findings = Column(Integer, default=0)
    severity_counts_json = Column(Text, default="{}")
    scanners_json = Column(Text, default="[]")
    technologies_json = Column(Text, default="[]")
    discovered_urls_json = Column(Text, default="[]")
    forms_json = Column(Text, default="[]")
    findings_json = Column(Text, default="[]")
    metadata_json = Column(Text, default="{}")
    events_json = Column(Text, default="[]")
    started_at = Column(String(64), nullable=False)
    completed_at = Column(String(64), nullable=True)
    duration_ms = Column(Integer, nullable=True)
    error = Column(Text, nullable=True)


class ScanRepository:
    """Async repository storing scan state, findings, and event logs."""

    def __init__(self, database_url: Optional[str] = None) -> None:
        url = database_url or get_settings().resolved_database_url
        kwargs: dict = {"echo": False}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
            if ":memory:" in url:
                kwargs["poolclass"] = StaticPool
        self._engine = create_async_engine(url, **kwargs)
        self._session_factory = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

    async def init(self) -> None:
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def close(self) -> None:
        await self._engine.dispose()

    async def save_scan(self, detail: ScanDetail, events: Optional[list[ScanEvent]] = None) -> None:
        async with self._session_factory() as session:
            existing = await session.get(ScanRow, detail.scan_id)
            row = existing or ScanRow(scan_id=detail.scan_id)
            row.target_url = detail.target_url
            row.profile = detail.profile.value
            row.status = detail.status.value
            row.progress = detail.progress
            row.risk_score = detail.risk_score
            row.risk_grade = detail.risk_grade
            row.total_findings = detail.total_findings
            row.severity_counts_json = json.dumps(detail.severity_counts)
            row.scanners_json = json.dumps([s.model_dump() for s in detail.scanners])
            row.technologies_json = json.dumps(detail.technologies)
            row.discovered_urls_json = json.dumps(detail.discovered_urls)
            row.forms_json = json.dumps(detail.forms)
            row.findings_json = json.dumps([f.model_dump() for f in detail.findings])
            row.metadata_json = json.dumps(detail.metadata)
            if events is not None:
                row.events_json = json.dumps([e.model_dump() for e in events[-300:]])
            row.started_at = detail.started_at
            row.completed_at = detail.completed_at
            row.duration_ms = detail.duration_ms
            row.error = detail.error
            session.add(row)
            await session.commit()

    async def list_scans(self, limit: int = 50) -> list[ScanSummary]:
        async with self._session_factory() as session:
            stmt = select(ScanRow).order_by(desc(ScanRow.started_at)).limit(limit)
            rows = (await session.execute(stmt)).scalars().all()
            return [self._row_to_summary(r) for r in rows]

    async def get_scan(self, scan_id: str) -> Optional[ScanDetail]:
        async with self._session_factory() as session:
            row = await session.get(ScanRow, scan_id)
            return self._row_to_detail(row) if row else None

    async def get_events(self, scan_id: str) -> list[ScanEvent]:
        async with self._session_factory() as session:
            row = await session.get(ScanRow, scan_id)
            if not row or not row.events_json:
                return []
            return [ScanEvent(**e) for e in json.loads(row.events_json)]

    async def delete_scan(self, scan_id: str) -> bool:
        async with self._session_factory() as session:
            result = await session.execute(delete(ScanRow).where(ScanRow.scan_id == scan_id))
            await session.commit()
            return (result.rowcount or 0) > 0

    @staticmethod
    def _row_to_summary(row: ScanRow) -> ScanSummary:
        return ScanSummary(
            scan_id=row.scan_id,
            target_url=row.target_url,
            profile=ScanProfile(row.profile),
            status=ScanStatus(row.status),
            progress=row.progress or 0,
            risk_score=row.risk_score or 0,
            risk_grade=row.risk_grade or "A",
            total_findings=row.total_findings or 0,
            severity_counts=json.loads(row.severity_counts_json or "{}"),
            started_at=row.started_at,
            completed_at=row.completed_at,
            duration_ms=row.duration_ms,
            error=row.error,
        )

    @classmethod
    def _row_to_detail(cls, row: ScanRow) -> ScanDetail:
        base = cls._row_to_summary(row)
        return ScanDetail(
            **base.model_dump(),
            scanners=[ScannerProgress(**s) for s in json.loads(row.scanners_json or "[]")],
            technologies=json.loads(row.technologies_json or "[]"),
            discovered_urls=json.loads(row.discovered_urls_json or "[]"),
            forms=json.loads(row.forms_json or "[]"),
            findings=[Finding(**f) for f in json.loads(row.findings_json or "[]")],
            metadata=json.loads(row.metadata_json or "{}"),
        )


repository = ScanRepository()
