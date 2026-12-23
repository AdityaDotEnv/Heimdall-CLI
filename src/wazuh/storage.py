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
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    String,
    Text,
    create_engine,
    func,
    inspect,
    or_,
    select,
    text,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session

from src.models import Alert

# Load the Postgres driver now, at import, rather than leaving it to
# SQLAlchemy's first connect.
#
# ``psycopg2-binary`` vendors its own OpenSSL (``libssl-8bd944e8.so.3``), and
# TensorFlow statically links a conflicting one. Whichever is loaded first
# wins the symbols, and the loser crashes: with TensorFlow first, the next
# Postgres connect segfaults the interpreter with no Python traceback. The
# inference service hit this exactly -- it imports this module at startup but
# loads its Keras model lazily, so the first dashboard query against Postgres
# took the whole process down.
#
# Importing here is enough to fix the order, because every entry point reaches
# this module through an ordinary import before any model is loaded. It is
# deliberately not conditional on the DSN: the DSN is not known at import time,
# and this is the only moment the ordering is still ours to choose.
try:  # pragma: no cover - import-order guard, not behaviour
    import psycopg2  # noqa: F401
except Exception:  # ImportError on SQLite-only installs; anything else is not fatal either
    pass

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


class StorageError(RuntimeError):
    """A database operation failed.

    Raised instead of letting a raw DBAPI error reach the REPL. An operator
    needs to know that the *database* is the problem, with the original error
    attached -- a bare `OperationalError` traceback in a terminal reads as an
    application crash, and the usual reaction is to assume the alerts are gone
    (issue #153).
    """


@dataclass(frozen=True)
class AlertQuery:
    """What to select. Shared by the CLI and the dashboard API (issue #153).

    One filter object rather than a widening parameter list, so the terminal
    and a future HTTP endpoint select with the same semantics instead of two
    implementations that agree until they do not.

    Every field maps to an indexed column, and every one is optional: an empty
    query means "everything", which is the thing a count has to be able to
    express.
    """

    #: One severity, or several. A list is an OR.
    severity: Optional[str | Sequence[str]] = None
    source: Optional[str] = None
    #: Matches either agent_id or agent_name -- either may be what the caller has.
    host: Optional[str] = None
    source_ip: Optional[str] = None
    user: Optional[str] = None
    rule_id: Optional[str] = None
    #: Inclusive lower bound and exclusive upper bound on the event timestamp.
    since: Optional[datetime] = None
    until: Optional[datetime] = None

    @property
    def is_empty(self) -> bool:
        return not any(
            value is not None
            for value in (
                self.severity, self.source, self.host, self.source_ip,
                self.user, self.rule_id, self.since, self.until,
            )
        )

    def describe(self) -> str:
        """A short human-readable rendering, for headers and error messages."""
        parts: list[str] = []
        if self.severity is not None:
            values = [self.severity] if isinstance(self.severity, str) else list(self.severity)
            parts.append("severity " + "/".join(str(v) for v in values))
        if self.source:
            parts.append(f"source {self.source}")
        if self.host:
            parts.append(f"host {self.host}")
        if self.source_ip:
            parts.append(f"ip {self.source_ip}")
        if self.user:
            parts.append(f"user {self.user}")
        if self.rule_id:
            parts.append(f"rule {self.rule_id}")
        if self.since:
            parts.append(f"since {self.since.isoformat()}")
        if self.until:
            parts.append(f"until {self.until.isoformat()}")
        return ", ".join(parts) or "no filter"

    def clauses(self) -> list[Any]:
        """SQL predicates for this query, against indexed columns only."""
        clauses: list[Any] = []
        if self.severity is not None:
            values = [self.severity] if isinstance(self.severity, str) else list(self.severity)
            normalised = [str(v).strip().lower() for v in values if str(v).strip()]
            if normalised:
                clauses.append(AlertRecord.severity.in_(normalised))
        if self.source:
            clauses.append(AlertRecord.source == self.source)
        if self.host:
            clauses.append(
                or_(AlertRecord.agent_id == self.host, AlertRecord.agent_name == self.host)
            )
        if self.source_ip:
            clauses.append(AlertRecord.source_ip == self.source_ip)
        if self.user:
            clauses.append(AlertRecord.username == self.user)
        if self.rule_id:
            clauses.append(AlertRecord.rule_id == str(self.rule_id))
        # Compared in UTC. A naive bound would be interpreted by the driver in
        # whatever the session timezone happens to be, which is how a "last
        # hour" filter silently returns nothing.
        if self.since is not None:
            clauses.append(AlertRecord.ts >= _to_utc(self.since))
        if self.until is not None:
            clauses.append(AlertRecord.ts < _to_utc(self.until))
        return clauses


#: Columns a caller may sort by, mapped to the model attribute. An allow-list
#: rather than getattr: the sort key reaches here from a CLI argument and
#: eventually an HTTP query string.
SORTABLE_COLUMNS: dict[str, Any] = {
    "ts": AlertRecord.ts,
    "ingested_at": AlertRecord.ingested_at,
    "severity": AlertRecord.severity,
    "source": AlertRecord.source,
    "rule_id": AlertRecord.rule_id,
    "agent_name": AlertRecord.agent_name,
    "id": AlertRecord.id,
}

#: Rows returned when a caller does not say. Not a ceiling -- `limit` may be
#: anything, and `None` means no limit at all. The old `recent()` default of 10
#: was a display convenience that became an invisible cap (issue #153).
DEFAULT_PAGE_SIZE = 50


@dataclass(frozen=True)
class AlertPage:
    """One page of alerts, and enough context to page through the rest.

    ``total`` is the number of rows matching the *filter*, not the number in
    this page. That distinction is the whole point: a terminal that prints
    "25 alerts" while the table holds 1,030 is the defect this issue exists to
    close, and it cannot be stated correctly without carrying the real total
    alongside the slice.
    """

    alerts: list[Alert]
    total: int
    limit: Optional[int]
    offset: int
    query: "AlertQuery"

    def __len__(self) -> int:
        return len(self.alerts)

    def __iter__(self):
        return iter(self.alerts)

    @property
    def has_more(self) -> bool:
        return (self.offset + len(self.alerts)) < self.total

    @property
    def next_offset(self) -> Optional[int]:
        return self.offset + len(self.alerts) if self.has_more else None

    @property
    def shown_range(self) -> tuple[int, int]:
        """1-based inclusive range of rows in this page, for a header line."""
        if not self.alerts:
            return (0, 0)
        return (self.offset + 1, self.offset + len(self.alerts))

    def summary(self) -> str:
        first, last = self.shown_range
        if not self.alerts:
            return f"no alerts match ({self.query.describe()}); {self.total} total"
        return (
            f"showing {first}-{last} of {self.total} ({self.query.describe()})"
            + (f"; more available from offset {self.next_offset}" if self.has_more else "")
        )


class AlertStore:
    """Simple repository for persisting and deduplicating Alert objects."""

    def __init__(self, dsn: str = "sqlite:///alerts.db") -> None:
        self.engine = create_engine(dsn, future=True)
        #: Kept for error messages. A wrong database is the first thing to
        #: check when the table looks emptier than it should (issue #153), and
        #: the operator cannot check it if we never say which one we opened.
        self.dsn = dsn
        self._migrate_schema()
        Base.metadata.create_all(self.engine)

    # -- sessions -------------------------------------------------------

    @contextmanager
    def _session(self):
        """A session whose database failures arrive as `StorageError`.

        The driver's own exception says "relation does not exist" or
        "connection refused" with a SQLAlchemy traceback, which in a terminal
        reads as the application breaking. What an operator needs to know is
        that the database is the problem and which database it was.
        """
        session = Session(self.engine)
        try:
            yield session
        except SQLAlchemyError as exc:
            raise StorageError(
                f"alert database query failed against {_redact_dsn(self.dsn)}: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        finally:
            session.close()

    def describe_backend(self) -> dict[str, Any]:
        """Which database is actually being read, and what is in it.

        The original defect in issue #153 -- roughly 1,030 alerts present but
        not displayed -- is the kind that a connection pointed at the wrong
        database or schema produces, and that is indistinguishable from "no
        alerts" unless something reports the target. This is that something.
        """
        url = self.engine.url
        info: dict[str, Any] = {
            "dialect": url.get_backend_name(),
            "database": url.database,
            "host": url.host,
            "port": url.port,
            "dsn": _redact_dsn(self.dsn),
        }
        try:
            with self._session() as session:
                info["alert_count"] = int(
                    session.execute(select(func.count()).select_from(AlertRecord)).scalar_one()
                )
                if url.get_backend_name().startswith("postgres"):
                    info["current_schema"] = session.execute(text("select current_schema()")).scalar()
                    info["search_path"] = session.execute(text("show search_path")).scalar()
                info["tables"] = sorted(inspect(self.engine).get_table_names())
        except StorageError as exc:
            info["error"] = str(exc)
        return info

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

    def count(self, query: Optional[AlertQuery] = None) -> int:
        """How many alerts match `query`, or all of them when it is None.

        Counted in SQL. The obvious alternative -- fetch and call ``len`` --
        is what makes an application disagree with ``SELECT count(*)``: the
        fetch carries a limit, so the "count" is really the page size
        (issue #153).
        """
        with self._session() as session:
            stmt = select(func.count()).select_from(AlertRecord)
            if query is not None:
                for clause in query.clauses():
                    stmt = stmt.where(clause)
            return int(session.execute(stmt).scalar_one())

    def get(self, alert_id: str) -> AlertRecord | None:
        with self._session() as session:
            return session.get(AlertRecord, alert_id)

    def page(
        self,
        query: Optional[AlertQuery] = None,
        *,
        limit: Optional[int] = DEFAULT_PAGE_SIZE,
        offset: int = 0,
        order_by: str = "ts",
        descending: bool = True,
    ) -> AlertPage:
        """One page of matching alerts, newest first by default.

        ``limit=None`` returns everything that matches, for a caller that
        genuinely wants it (an export, a count-and-verify). It is opt-in
        because the default must not be "load the table".

        **Ordering carries an explicit tiebreaker**, and that is not cosmetic.
        ``ORDER BY ts DESC`` alone is not a total order whenever alerts share a
        timestamp -- which happens constantly, because a burst of failed logins
        or a scenario generator stamps many events at the same instant. The
        database is then free to return tied rows in any order, and it need not
        pick the same one twice. Paging through that silently skips some rows
        and repeats others. Appending ``id`` makes the order total, so page
        boundaries are stable and ``offset`` means what it says.
        """
        query = query or AlertQuery()
        if limit is not None and limit < 1:
            return AlertPage(alerts=[], total=self.count(query), limit=limit, offset=offset, query=query)
        if offset < 0:
            raise ValueError(f"offset must not be negative, got {offset}")

        column = SORTABLE_COLUMNS.get(order_by)
        if column is None:
            raise ValueError(
                f"cannot sort by {order_by!r}; choose one of {', '.join(sorted(SORTABLE_COLUMNS))}"
            )

        with self._session() as session:
            stmt = select(AlertRecord)
            for clause in query.clauses():
                stmt = stmt.where(clause)

            primary = column.desc() if descending else column.asc()
            tiebreak = AlertRecord.id.desc() if descending else AlertRecord.id.asc()
            stmt = stmt.order_by(primary, tiebreak).offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)

            rows = session.execute(stmt).scalars().all()
            alerts = [row.to_alert() for row in rows]

        return AlertPage(
            alerts=alerts,
            total=self.count(query),
            limit=limit,
            offset=offset,
            query=query,
        )

    def iter_all(
        self,
        query: Optional[AlertQuery] = None,
        *,
        batch_size: int = 500,
        order_by: str = "ts",
        descending: bool = True,
    ):
        """Yield every matching alert, a batch at a time.

        For an export or a verification pass over more rows than belong in
        memory at once. Uses the same total ordering as ``page``, so a row is
        yielded exactly once.
        """
        offset = 0
        while True:
            batch = self.page(
                query, limit=batch_size, offset=offset,
                order_by=order_by, descending=descending,
            )
            if not batch.alerts:
                return
            yield from batch.alerts
            offset += len(batch.alerts)
            if not batch.has_more:
                return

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
        return self.page(
            AlertQuery(severity=severity), limit=limit, offset=0
        ).alerts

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


def _redact_dsn(dsn: str) -> str:
    """A DSN safe to print: credentials removed, target kept.

    The target is the useful half when diagnosing "where did my alerts go",
    and the password is the half that must not reach a terminal or a log.
    """
    if "://" not in dsn:
        return dsn
    scheme, _, rest = dsn.partition("://")
    if "@" not in rest:
        return dsn
    credentials, _, location = rest.rpartition("@")
    user = credentials.split(":", 1)[0]
    return f"{scheme}://{user}:***@{location}" if user else f"{scheme}://***@{location}"
