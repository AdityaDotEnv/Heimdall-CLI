"""Persistence for ingested alerts.

Works against either SQLite (default, zero-config, good for local dev) or
Postgres (via POSTGRES_DSN) — same schema, same code path. Dedup is
enforced at the database level via a unique constraint on alert ID.

Every normalised field of an ``Alert`` is its own column. An earlier version
kept five columns and pushed everything else into a 1–4 KB ``payload`` JSON
blob, which meant "show me alerts from this IP" could not be expressed as a
query: callers pulled hundreds of rows back and filtered them in Python.
Promoting the fields makes those reads indexed lookups and makes the table
readable with plain SQL, which matters when the database is the evidence a
reviewer inspects.

The one JSON column left is ``raw_event``: the event exactly as the SIEM
emitted it, kept for provenance. It is a JSON document by nature, and storing
it unparsed is the point — it is what lets an analyst see the untouched source
of any parsed field. No parsed value is ever read back out of it.

Existing databases migrate in place on first open; see ``_migrate_schema``.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    String,
    Text,
    create_engine,
    inspect,
    or_,
    select,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Session

from src.models import Alert

logger = logging.getLogger(__name__)

# Upper bound on how many recent rows find_related() will consider. The
# matching itself is now done in SQL against indexed columns rather than by
# scanning JSON in Python, so this is a recency bound rather than a
# performance workaround.
_RELATED_SCAN_LIMIT = 500

#: Separator for the small ID lists (MITRE tactics/techniques). A delimited
#: string keeps these greppable with LIKE and avoids reintroducing a JSON
#: column for what is usually one or two short identifiers. A dedicated join
#: table would be the next step if these ever need to be queried relationally.
_LIST_SEP = ","


class Base(DeclarativeBase):
    pass


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True)
    ts = Column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at = Column(DateTime(timezone=True), nullable=False)

    severity = Column(String, nullable=False, index=True)
    severity_raw = Column(Integer)
    source = Column(String, nullable=False, index=True)

    rule_id = Column(String, index=True)
    rule_description = Column(Text)

    agent_id = Column(String, index=True)
    agent_name = Column(String, index=True)

    source_ip = Column(String, index=True)
    dest_ip = Column(String, index=True)
    # "user" is a reserved word in Postgres; the column is named explicitly so
    # the mapping does not depend on the dialect quoting it for us.
    username = Column("username", String, index=True)

    decoder = Column(String)
    location = Column(Text)

    mitre_tactics = Column(Text)
    mitre_techniques = Column(Text)

    raw_log = Column(Text)
    #: The source event exactly as received. Provenance, not a convenience
    #: blob: no parsed field is read back out of here.
    raw_event = Column(JSON)

    # -- conversion -----------------------------------------------------

    def to_alert(self) -> Alert:
        """Rebuild the domain object from columns."""
        return Alert(
            id=self.id,
            ts=_to_utc(self.ts),
            ingested_at=_to_utc(self.ingested_at),
            severity=self.severity,
            severity_raw=self.severity_raw,
            rule_id=self.rule_id,
            rule_description=self.rule_description,
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            source_ip=self.source_ip,
            dest_ip=self.dest_ip,
            user=self.username,
            decoder=self.decoder,
            location=self.location,
            mitre_tactics=_split_ids(self.mitre_tactics),
            mitre_techniques=_split_ids(self.mitre_techniques),
            raw_log=self.raw_log,
            full_log=_as_dict(self.raw_event),
            source=self.source,
        )

    @property
    def payload(self) -> dict[str, Any]:
        """The alert as a dict, derived from the columns.

        Kept so callers written against the old JSON column keep working. It
        is computed on access -- nothing stores it -- so it cannot drift from
        the columns the way a duplicated blob would.
        """
        return self.to_alert().model_dump(mode="json")

    @classmethod
    def from_alert(cls, alert: Alert) -> "AlertRecord":
        return cls(
            id=alert.id,
            ts=_to_utc(alert.ts),
            ingested_at=_to_utc(alert.ingested_at) or datetime.now(timezone.utc),
            severity=alert.severity.value,
            severity_raw=alert.severity_raw,
            source=alert.source,
            rule_id=alert.rule_id,
            rule_description=alert.rule_description,
            agent_id=alert.agent_id,
            agent_name=alert.agent_name,
            source_ip=alert.source_ip,
            dest_ip=alert.dest_ip,
            username=alert.user,
            decoder=alert.decoder,
            location=alert.location,
            mitre_tactics=_join_ids(alert.mitre_tactics),
            mitre_techniques=_join_ids(alert.mitre_techniques),
            raw_log=alert.raw_log,
            raw_event=alert.full_log,
        )


def _join_ids(values: list[str] | None) -> Optional[str]:
    if not values:
        return None
    return _LIST_SEP.join(str(v).strip() for v in values if str(v).strip())


def _split_ids(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(_LIST_SEP) if part.strip()]


def _to_utc(value: Optional[datetime]) -> Optional[datetime]:
    """Normalise a timestamp to timezone-aware UTC.

    SQLite has no timezone type: SQLAlchemy writes the wall-clock time and
    drops the offset, so an alert stamped ``10:57+05:30`` would read back as a
    naive ``10:57`` and compare as if it were UTC -- five and a half hours
    wrong. Converting on the way in makes every stored timestamp directly
    comparable, which the MTTD/MTTR measurements depend on; attaching UTC on
    the way out restores the awareness the column cannot carry.

    Reading from the old JSON blob hid this, because the ISO string kept its
    offset.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _as_dict(value: Any) -> Optional[dict[str, Any]]:
    """Read ``raw_event`` back as a dict.

    Rows written by the ORM come back decoded; rows written by the migration's
    raw SQL come back as a string, so both shapes are accepted.
    """
    if value is None or isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            return None
        return decoded if isinstance(decoded, dict) else None
    return None


#: Columns added after the original five-column schema, with the DDL type used
#: when upgrading an existing table in place.
_ADDED_COLUMNS: tuple[tuple[str, str], ...] = (
    ("severity_raw", "INTEGER"),
    ("rule_id", "VARCHAR"),
    ("rule_description", "TEXT"),
    ("agent_id", "VARCHAR"),
    ("agent_name", "VARCHAR"),
    ("source_ip", "VARCHAR"),
    ("dest_ip", "VARCHAR"),
    ("username", "VARCHAR"),
    ("decoder", "VARCHAR"),
    ("location", "TEXT"),
    ("mitre_tactics", "TEXT"),
    ("mitre_techniques", "TEXT"),
    ("raw_log", "TEXT"),
    ("raw_event", "JSON"),
)


class AlertStore:
    """Simple repository for persisting and deduplicating Alert objects."""

    def __init__(self, dsn: str = "sqlite:///alerts.db") -> None:
        self.engine = create_engine(dsn, future=True)
        self._migrate_schema()
        Base.metadata.create_all(self.engine)

    # -- migration ------------------------------------------------------

    def _migrate_schema(self) -> None:
        """Bring an existing ``alerts`` table up to the column-per-field shape.

        Runs before ``create_all`` so a database written by the previous
        version keeps its rows: the new columns are added, backfilled from each
        row's ``payload``, and only then is the blob dropped. A fresh database
        has no table yet and skips straight through.
        """
        inspector = inspect(self.engine)
        if "alerts" not in inspector.get_table_names():
            return

        existing = {col["name"] for col in inspector.get_columns("alerts")}
        missing = [(name, ddl) for name, ddl in _ADDED_COLUMNS if name not in existing]

        if missing:
            with self.engine.begin() as connection:
                for name, ddl in missing:
                    # ADD COLUMN is the one schema change both SQLite and
                    # Postgres do cheaply, without rewriting the table.
                    connection.execute(text(f"ALTER TABLE alerts ADD COLUMN {name} {ddl}"))
            logger.info("alerts: added %d column(s) for relational storage", len(missing))

        if "payload" in existing:
            migrated = self._backfill_from_payload()
            logger.info("alerts: backfilled %d row(s) from the payload blob", migrated)
            self._drop_payload_column()

    def _backfill_from_payload(self) -> int:
        """Populate the new columns from each row's old JSON blob."""
        migrated = 0
        with self.engine.begin() as connection:
            rows = connection.execute(text("SELECT id, payload FROM alerts")).fetchall()
            for row in rows:
                payload = row.payload
                if isinstance(payload, str):
                    try:
                        payload = json.loads(payload)
                    except (TypeError, ValueError):
                        logger.warning(
                            "alerts: row %s has an unreadable payload; left unmigrated", row.id
                        )
                        continue
                if not isinstance(payload, dict):
                    continue
                connection.execute(
                    text(
                        "UPDATE alerts SET severity_raw=:severity_raw, rule_id=:rule_id, "
                        "rule_description=:rule_description, agent_id=:agent_id, "
                        "agent_name=:agent_name, source_ip=:source_ip, dest_ip=:dest_ip, "
                        "username=:username, decoder=:decoder, location=:location, "
                        "mitre_tactics=:mitre_tactics, mitre_techniques=:mitre_techniques, "
                        "raw_log=:raw_log, raw_event=:raw_event WHERE id=:id"
                    ),
                    {
                        "id": row.id,
                        "severity_raw": payload.get("severity_raw"),
                        "rule_id": payload.get("rule_id"),
                        "rule_description": payload.get("rule_description"),
                        "agent_id": payload.get("agent_id"),
                        "agent_name": payload.get("agent_name"),
                        "source_ip": payload.get("source_ip"),
                        "dest_ip": payload.get("dest_ip"),
                        "username": payload.get("user"),
                        "decoder": payload.get("decoder"),
                        "location": payload.get("location"),
                        "mitre_tactics": _join_ids(payload.get("mitre_tactics")),
                        "mitre_techniques": _join_ids(payload.get("mitre_techniques")),
                        "raw_log": payload.get("raw_log"),
                        "raw_event": _as_json_text(payload.get("full_log")),
                    },
                )
                migrated += 1
        return migrated

    def _drop_payload_column(self) -> None:
        """Remove the blob once every field it held lives in a column.

        SQLite gained DROP COLUMN in 3.35; on an older build the column is
        left in place and simply stops being written, which is harmless.
        """
        try:
            with self.engine.begin() as connection:
                connection.execute(text("ALTER TABLE alerts DROP COLUMN payload"))
            logger.info("alerts: dropped the payload blob column")
        except Exception as exc:
            logger.warning(
                "alerts: could not drop the payload column (%s); it is no longer "
                "written and can be removed manually",
                exc,
            )

    # -- writes ---------------------------------------------------------

    def save_all(self, alerts: list[Alert]) -> int:
        """Insert alerts, skipping any whose ID already exists.

        Returns the number of newly inserted rows.
        """
        if not alerts:
            return 0

        inserted = 0
        with Session(self.engine) as session:
            for alert in alerts:
                if session.get(AlertRecord, alert.id) is not None:
                    continue
                session.add(AlertRecord.from_alert(alert))
                inserted += 1
            session.commit()
        return inserted

    # -- reads ----------------------------------------------------------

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
            return [row.to_alert() for row in rows]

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

        The match is expressed in SQL against indexed columns. It previously
        pulled `scan_limit` recent rows back and compared JSON fields in
        Python, which silently missed older matches whenever that window
        filled up with unrelated alerts.

        At least one of source_ip/user/host must be given, or nothing can
        match and an empty list is returned immediately.
        """
        if not any([source_ip, user, host]):
            return []

        clauses = []
        if source_ip is not None:
            clauses.append(AlertRecord.source_ip == source_ip)
        if user is not None:
            clauses.append(AlertRecord.username == user)
        if host is not None:
            clauses.append(or_(AlertRecord.agent_id == host, AlertRecord.agent_name == host))

        with Session(self.engine) as session:
            stmt = select(AlertRecord).where(or_(*clauses))
            if before is not None:
                stmt = stmt.where(AlertRecord.ts < before)
            if exclude_alert_id is not None:
                stmt = stmt.where(AlertRecord.id != exclude_alert_id)
            stmt = stmt.order_by(AlertRecord.ts.desc()).limit(min(limit, scan_limit))
            return [row.to_alert() for row in session.execute(stmt).scalars().all()]


def _as_json_text(value: Any) -> Any:
    """Encode a value destined for the JSON ``raw_event`` column.

    The backfill writes through a raw SQL statement, which does not get the
    ORM type's serialisation, so a dict has to be encoded here.
    """
    if value is None or isinstance(value, str):
        return value
    try:
        return json.dumps(value)
    except (TypeError, ValueError):
        return None
