"""Persistence for ingested alerts.

Works against either SQLite (default, zero-config, good for local dev) or
Postgres (via POSTGRES_DSN) — same schema, same code path. Dedup is
enforced at the database level via a unique constraint on alert ID.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Column, DateTime, String, create_engine, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import DeclarativeBase, Session

from src.models import Alert

# Upper bound on how many recent rows find_related() will pull from the DB
# and filter in Python before giving up. Alert correlation only needs to
# reach back a bounded distance in time (recent history, not the whole
# table), and filtering in Python (rather than querying into the `payload`
# JSON blob) keeps this simple and DB-agnostic (SQLite/Postgres both
# supported — see module docstring). Fine for this project's scale; a
# dedicated (source_ip, user, agent_id) index would be the next step if
# the alerts table grows large enough for this to matter.
_RELATED_SCAN_LIMIT = 500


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

    def recent(
        self,
        *,
        limit: int = 10,
        severity: Optional[str] = None,
    ) -> list[Alert]:
        """The most recent alerts, newest first, optionally one severity only.

        Added for the SOC agent's `list_alerts` tool: an analyst asking "show
        me the last five high severity alerts" needs an ordered read, and
        without one the agent would have no choice but to answer from the
        model's imagination.
        """
        if limit < 1:
            return []
        with Session(self.engine) as session:
            query = session.query(AlertRecord)
            if severity:
                query = query.filter(AlertRecord.severity == severity.lower())
            rows = query.order_by(AlertRecord.ts.desc()).limit(limit).all()
        return [Alert.model_validate(row.payload) for row in rows]

    def find_related(
        self,
        *,
        source_ip: Optional[str] = None,
        user: Optional[str] = None,
        host: Optional[str] = None,
        exclude_alert_id: Optional[str] = None,
        before: Optional[datetime] = None,
        limit: int = 10,
        scan_limit: int = _RELATED_SCAN_LIMIT,
    ) -> list[Alert]:
        """Return up to `limit` most recent alerts that share a source IP,
        user, or host with the given values, newest first.

        Matching is on ANY of the three keys, not all of them — an attacker
        might pivot from one IP to another while reusing the same
        credential, or move across hosts under the same account, so
        requiring every key to match would miss exactly the kind of lateral
        movement this correlation is meant to catch. `host` matches against
        either `agent_id` or `agent_name`, since either may be what the
        caller has on hand.

        At least one of source_ip/user/host must be given, or nothing can
        match and an empty list is returned immediately.
        """
        if not any([source_ip, user, host]):
            return []

        with Session(self.engine) as session:
            stmt = select(AlertRecord).order_by(AlertRecord.ts.desc()).limit(scan_limit)
            if before is not None:
                stmt = stmt.where(AlertRecord.ts < before)
            records = session.execute(stmt).scalars().all()

        matched: list[Alert] = []
        for record in records:
            if exclude_alert_id is not None and record.id == exclude_alert_id:
                continue
            payload = record.payload
            if source_ip is not None and payload.get("source_ip") == source_ip:
                pass
            elif user is not None and payload.get("user") == user:
                pass
            elif host is not None and host in (payload.get("agent_id"), payload.get("agent_name")):
                pass
            else:
                continue
            matched.append(Alert.model_validate(payload))
            if len(matched) >= limit:
                break

        return matched
