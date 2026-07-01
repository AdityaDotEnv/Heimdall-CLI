"""Persistence for ingested alerts.

Works against either SQLite (default, zero-config, good for local dev) or
Postgres (via POSTGRES_DSN) — same schema, same code path. Dedup is
enforced at the database level via a unique constraint on alert ID.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, String, create_engine
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import DeclarativeBase, Session

from src.models import Alert


class Base(DeclarativeBase):
    pass


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True)
    ts = Column(DateTime(timezone=True), nullable=False)
    ingested_at = Column(DateTime(timezone=True), nullable=False)
    severity = Column(String, nullable=False)
    source = Column(String, nullable=False)
    payload = Column(JSON, nullable=False)


class AlertStore:
    """Simple repository for persisting and deduplicating Alert objects."""

    def __init__(self, dsn: str = "sqlite:///alerts.db") -> None:
        self.engine = create_engine(dsn, future=True)
        Base.metadata.create_all(self.engine)

    def save_all(self, alerts: list[Alert]) -> int:
        """Insert alerts, skipping any whose ID already exists.

        Returns the number of newly inserted rows.
        """
        if not alerts:
            return 0

        inserted = 0
        with Session(self.engine) as session:
            for alert in alerts:
                exists = session.get(AlertRecord, alert.id)
                if exists is not None:
                    continue
                record = AlertRecord(
                    id=alert.id,
                    ts=alert.ts,
                    ingested_at=alert.ingested_at or datetime.now(timezone.utc),
                    severity=alert.severity.value,
                    source=alert.source,
                    payload=alert.model_dump(mode="json"),
                )
                session.add(record)
                inserted += 1
            session.commit()
        return inserted

    def count(self) -> int:
        with Session(self.engine) as session:
            return session.query(AlertRecord).count()

    def get(self, alert_id: str) -> AlertRecord | None:
        with Session(self.engine) as session:
            return session.get(AlertRecord, alert_id)
