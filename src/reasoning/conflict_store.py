"""Persistence for hallucination-guard conflict/audit records.

Same shape as ``src.wazuh.storage.AlertStore``: works against either
SQLite (default, zero-config) or Postgres (via the same ``POSTGRES_DSN``
the rest of the app uses), same schema, same code path. The full triage
prompt/response pair is stored verbatim in ``payload`` so a flagged
conflict can be fully reconstructed and audited later (issue 18, AC:
"Log all conflicts with full prompt + response for audit").
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Session

from src.models.conflict import ConflictRecord


class Base(DeclarativeBase):
    pass


class ConflictLogRecord(Base):
    __tablename__ = "triage_conflicts"

    id = Column(String, primary_key=True)
    alert_id = Column(String, nullable=False, index=True)
    status = Column(String, nullable=False, index=True)
    detected_at = Column(DateTime(timezone=True), nullable=False)
    payload = Column(JSON, nullable=False)


class ConflictStore:
    """Repository for persisting ``ConflictRecord`` audit entries."""

    def __init__(self, dsn: str = "sqlite:///conflicts.db") -> None:
        self.engine = create_engine(dsn, future=True)
        Base.metadata.create_all(self.engine)

    def save(self, record: ConflictRecord) -> None:
        """Insert a conflict record. Guard checks always produce a fresh
        ``id`` (uuid4), so this is an insert, not an upsert."""
        with Session(self.engine) as session:
            row = ConflictLogRecord(
                id=record.id,
                alert_id=record.alert_id,
                status=record.status.value,
                detected_at=record.detected_at or datetime.now(timezone.utc),
                payload=record.model_dump(mode="json"),
            )
            session.add(row)
            session.commit()

    def get(self, conflict_id: str) -> ConflictRecord | None:
        with Session(self.engine) as session:
            row = session.get(ConflictLogRecord, conflict_id)
            if row is None:
                return None
            return ConflictRecord.model_validate(row.payload)

    def list_for_alert(self, alert_id: str) -> list[ConflictRecord]:
        with Session(self.engine) as session:
            stmt = select(ConflictLogRecord).where(ConflictLogRecord.alert_id == alert_id).order_by(
                ConflictLogRecord.detected_at.asc()
            )
            rows = session.execute(stmt).scalars().all()
            return [ConflictRecord.model_validate(r.payload) for r in rows]

    def count(self) -> int:
        with Session(self.engine) as session:
            return session.query(ConflictLogRecord).count()
