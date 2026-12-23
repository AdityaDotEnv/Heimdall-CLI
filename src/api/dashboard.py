"""Dashboard metrics and the API that serves them (issue #159, QoL#8).

The GUI the issue asks for should show *useful operational information* sourced
from real backend data, not decorative charts. So every number here is computed
in SQL from the same ``AlertStore`` the CLI reads -- the dashboard and the
terminal cannot disagree about how many critical alerts there are, because they
count them the same way.

The aggregation reuses the ``AlertQuery`` filter from #153, so a filtered
dashboard view and a filtered ``alerts`` command select identically. Counts are
``GROUP BY`` queries, never a fetch-and-tally in Python -- a dashboard that
loaded the table to count it would fall over on the 1,030-row database that
motivated #153.

This module is the backend half of #159. The React/TypeScript frontend consumes
these endpoints; see ``frontend/`` and ``docs/gui.md``.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from src.mitre.mapping import TACTIC_NAMES
from src.wazuh.storage import AlertQuery, AlertRecord, AlertStore, StorageError, _split_ids

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

#: Severity order for stable, meaningful sorting in the UI -- never alphabetical,
#: which would put critical after high.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


# ── Schemas ─────────────────────────────────────────────────────────────────


class SeverityCount(BaseModel):
    severity: str
    count: int


class SourceCount(BaseModel):
    source: str
    count: int


class HostCount(BaseModel):
    host: str
    count: int


class TimeBucket(BaseModel):
    #: ISO start of the bucket, UTC.
    bucket: str
    count: int


class AttackCount(BaseModel):
    """One ATT&CK tactic or technique and how many alerts mapped to it."""

    name: str
    count: int


class AttackCoverage(BaseModel):
    """What the alert set looks like in ATT&CK terms.

    The triage question a severity count cannot answer: not "how loud is it"
    but "what is the adversary actually doing". ``mapped`` against
    ``total_alerts`` is the honest denominator -- an unmapped alert is not a
    tactic with zero hits, it is an alert nobody has mapped yet.
    """

    tactics: list[AttackCount]
    techniques: list[AttackCount]
    mapped: int
    total_alerts: int


class Overview(BaseModel):
    """The top-of-dashboard numbers, all from live data."""

    total_alerts: int
    by_severity: list[SeverityCount]
    by_source: list[SourceCount]
    top_hosts: list[HostCount]
    #: Alerts in the last 24h / 7d, for the "recent pressure" tiles.
    last_24h: int
    last_7d: int
    #: Backend identity, so the GUI can show which database it is reading --
    #: the same "which database is this" answer the CLI's `status` gives (#153).
    backend: dict[str, Any]
    generated_at: str


class SeriesPoint(BaseModel):
    bucket: str
    count: int


class AlertsOverTime(BaseModel):
    interval: str
    since: str
    until: str
    points: list[SeriesPoint]


class AlertRow(BaseModel):
    id: str
    timestamp: Optional[str]
    severity: Optional[str]
    severity_raw: Optional[int]
    rule_id: Optional[str]
    rule_description: Optional[str]
    host: Optional[str]
    source_ip: Optional[str]
    source: Optional[str]
    is_demo: bool


class AlertList(BaseModel):
    total: int
    limit: Optional[int]
    offset: int
    rows: list[AlertRow]


# ── Aggregation ─────────────────────────────────────────────────────────────


class DashboardMetrics:
    """Grouped counts over the alert store, in SQL.

    Thin by design: the store owns persistence and the query object, and this
    only adds the GROUP BY reads a dashboard needs and the CLI does not. Kept
    out of ``AlertStore`` so the storage module does not grow a second
    audience.
    """

    def __init__(self, store: AlertStore) -> None:
        self.store = store

    def _session(self):
        return self.store._session()

    def _apply(self, stmt, query: Optional[AlertQuery]):
        if query is not None:
            for clause in query.clauses():
                stmt = stmt.where(clause)
        return stmt

    def count_by_severity(self, query: Optional[AlertQuery] = None) -> list[SeverityCount]:
        stmt = self._apply(
            select(AlertRecord.severity, func.count()).group_by(AlertRecord.severity), query
        )
        with self._session() as session:
            rows = {sev: n for sev, n in session.execute(stmt).all()}
        # Every bucket present, in severity order, so the UI gets a stable
        # shape rather than a sparse map that omits the zeroes.
        ordered = [SeverityCount(severity=s, count=int(rows.get(s, 0))) for s in SEVERITY_ORDER]
        extra = [
            SeverityCount(severity=str(s), count=int(n))
            for s, n in rows.items() if s not in SEVERITY_ORDER
        ]
        return ordered + extra

    def count_by_source(self, query: Optional[AlertQuery] = None) -> list[SourceCount]:
        stmt = self._apply(
            select(AlertRecord.source, func.count())
            .group_by(AlertRecord.source)
            .order_by(func.count().desc()),
            query,
        )
        with self._session() as session:
            return [SourceCount(source=str(s or "unknown"), count=int(n))
                    for s, n in session.execute(stmt).all()]

    def top_hosts(self, limit: int = 10, query: Optional[AlertQuery] = None) -> list[HostCount]:
        host = func.coalesce(AlertRecord.agent_name, AlertRecord.agent_id)
        stmt = self._apply(
            select(host, func.count()).group_by(host).order_by(func.count().desc()).limit(limit),
            query,
        )
        with self._session() as session:
            return [HostCount(host=str(h or "unknown"), count=int(n))
                    for h, n in session.execute(stmt).all()]

    def attack_coverage(self, limit: int = 10, query: Optional[AlertQuery] = None) -> AttackCoverage:
        """ATT&CK tactic and technique counts.

        The two columns are comma-joined lists (``_join_ids``), so a plain
        ``GROUP BY`` would treat "Exfiltration,Collection" as its own bucket.
        The grouping still happens in SQL -- it is the *distinct combinations*
        that come back, a handful of rows -- and only that small result is
        split and tallied here. Scanning the alert table to do this would be
        the fetch-and-tally this module avoids everywhere else.
        """
        stmt = self._apply(
            select(
                AlertRecord.mitre_tactics, AlertRecord.mitre_techniques, func.count()
            ).group_by(AlertRecord.mitre_tactics, AlertRecord.mitre_techniques),
            query,
        )
        with self._session() as session:
            combos = session.execute(stmt).all()

        tactics: dict[str, int] = {}
        techniques: dict[str, int] = {}
        mapped = 0
        for raw_tactics, raw_techniques, n in combos:
            names = _split_ids(raw_tactics)
            ids = _split_ids(raw_techniques)
            if names or ids:
                mapped += int(n)
            for name in names:
                # Producers disagree: Wazuh group mapping writes tactic names
                # ("Defense Evasion"), the detector mapping writes IDs
                # ("TA0006"). Both are the same tactic, and left alone they
                # rank as two separate rows -- one of them unreadable. The ID
                # is the one that normalises, since names are unambiguous.
                name = TACTIC_NAMES.get(name.strip().upper(), name)
                tactics[name] = tactics.get(name, 0) + int(n)
            for ident in ids:
                techniques[ident] = techniques.get(ident, 0) + int(n)

        def rank(counts: dict[str, int]) -> list[AttackCount]:
            # Count first, then name, so equal counts do not reshuffle between
            # refreshes and make the panel look like it is changing.
            ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
            return [AttackCount(name=k, count=v) for k, v in ordered[:limit]]

        return AttackCoverage(
            tactics=rank(tactics),
            techniques=rank(techniques),
            mapped=mapped,
            total_alerts=sum(int(n) for _, _, n in combos),
        )

    def alerts_over_time(
        self,
        *,
        since: datetime,
        until: datetime,
        buckets: int = 24,
        query: Optional[AlertQuery] = None,
    ) -> list[SeriesPoint]:
        """A time series, bucketed in Python over a single ordered scan.

        Bucketing in Python rather than with dialect-specific date functions:
        ``strftime`` (SQLite) and ``date_trunc`` (Postgres) do not agree, and a
        series that renders only on one backend is a worse outcome than one
        scan over the window. The window is bounded by the caller, so the scan
        is bounded too.
        """
        if until <= since:
            return []
        span = (until - since).total_seconds()
        width = span / max(buckets, 1)

        window = AlertQuery(
            severity=query.severity if query else None,
            source=query.source if query else None,
            host=query.host if query else None,
            source_ip=query.source_ip if query else None,
            user=query.user if query else None,
            rule_id=query.rule_id if query else None,
            since=since,
            until=until,
        )
        counts = [0] * buckets
        for alert in self.store.iter_all(window, batch_size=1000, order_by="ts", descending=False):
            if alert.ts is None:
                continue
            offset = (alert.ts - since).total_seconds()
            index = min(int(offset / width), buckets - 1) if width > 0 else 0
            if 0 <= index < buckets:
                counts[index] += 1
        return [
            SeriesPoint(
                bucket=(since + timedelta(seconds=width * i)).isoformat(),
                count=counts[i],
            )
            for i in range(buckets)
        ]

    def overview(self) -> Overview:
        now = datetime.now(timezone.utc)
        return Overview(
            total_alerts=self.store.count(),
            by_severity=self.count_by_severity(),
            by_source=self.count_by_source(),
            top_hosts=self.top_hosts(),
            last_24h=self.store.count(AlertQuery(since=now - timedelta(days=1))),
            last_7d=self.store.count(AlertQuery(since=now - timedelta(days=7))),
            backend=self.store.describe_backend(),
            generated_at=now.isoformat(),
        )


# ── Wiring ──────────────────────────────────────────────────────────────────

_store: Optional[AlertStore] = None


def get_store() -> AlertStore:
    """The alert store the dashboard reads. Overridable in tests and embedders."""
    global _store
    if _store is None:
        from src.config.settings import get_settings

        dsn = getattr(get_settings(), "postgres_dsn", "") or "sqlite:///alerts.db"
        _store = AlertStore(dsn=dsn)
    return _store


def set_store(store: Optional[AlertStore]) -> None:
    global _store
    _store = store


def get_metrics(store: AlertStore = Depends(get_store)) -> DashboardMetrics:
    return DashboardMetrics(store)


def _query_from_params(
    severity: Optional[str], source: Optional[str], host: Optional[str],
    since_hours: Optional[float],
) -> AlertQuery:
    since = None
    if since_hours is not None and since_hours > 0:
        since = datetime.now(timezone.utc) - timedelta(hours=since_hours)
    severities = (
        [s.strip() for s in severity.split(",") if s.strip()] if severity else None
    )
    return AlertQuery(severity=severities, source=source, host=host, since=since)


# ── Endpoints ───────────────────────────────────────────────────────────────


@router.get("/overview", response_model=Overview, summary="Top-level operational metrics")
def overview(metrics: DashboardMetrics = Depends(get_metrics)) -> Overview:
    try:
        return metrics.overview()
    except StorageError as exc:
        from fastapi import HTTPException

        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get(
    "/alerts-over-time", response_model=AlertsOverTime,
    summary="Alert volume bucketed over a time window",
)
def alerts_over_time(
    hours: float = Query(24, gt=0, le=24 * 90),
    buckets: int = Query(24, ge=1, le=288),
    severity: Optional[str] = None,
    source: Optional[str] = None,
    host: Optional[str] = None,
    metrics: DashboardMetrics = Depends(get_metrics),
) -> AlertsOverTime:
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    query = _query_from_params(severity, source, host, None)
    points = metrics.alerts_over_time(since=since, until=now, buckets=buckets, query=query)
    return AlertsOverTime(
        interval=f"{hours}h", since=since.isoformat(), until=now.isoformat(), points=points
    )


@router.get("/severity", response_model=list[SeverityCount], summary="Alert count by severity")
def by_severity(
    source: Optional[str] = None, host: Optional[str] = None, since_hours: Optional[float] = None,
    metrics: DashboardMetrics = Depends(get_metrics),
) -> list[SeverityCount]:
    return metrics.count_by_severity(_query_from_params(None, source, host, since_hours))


@router.get(
    "/mitre", response_model=AttackCoverage,
    summary="ATT&CK tactic and technique coverage across the alert set",
)
def attack_coverage(
    limit: int = Query(10, ge=1, le=50),
    severity: Optional[str] = None,
    source: Optional[str] = None,
    host: Optional[str] = None,
    since_hours: Optional[float] = None,
    metrics: DashboardMetrics = Depends(get_metrics),
) -> AttackCoverage:
    try:
        return metrics.attack_coverage(
            limit=limit, query=_query_from_params(severity, source, host, since_hours)
        )
    except StorageError as exc:
        from fastapi import HTTPException

        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/sources", response_model=list[SourceCount], summary="Alert count by source")
def by_source(metrics: DashboardMetrics = Depends(get_metrics)) -> list[SourceCount]:
    return metrics.count_by_source()


@router.get("/top-hosts", response_model=list[HostCount], summary="Most-affected hosts")
def top_hosts(
    limit: int = Query(10, ge=1, le=100),
    metrics: DashboardMetrics = Depends(get_metrics),
) -> list[HostCount]:
    return metrics.top_hosts(limit=limit)


@router.get("/alerts", response_model=AlertList, summary="A filtered, paged slice of alerts")
def alerts(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = None,
    source: Optional[str] = None,
    host: Optional[str] = None,
    since_hours: Optional[float] = None,
    store: AlertStore = Depends(get_store),
) -> AlertList:
    from src.demo.mode import is_demo_record

    query = _query_from_params(severity, source, host, since_hours)
    try:
        page = store.page(query, limit=limit, offset=offset)
    except StorageError as exc:
        from fastapi import HTTPException

        raise HTTPException(status_code=503, detail=str(exc)) from exc

    rows = [
        AlertRow(
            id=a.id,
            timestamp=a.ts.isoformat() if a.ts else None,
            severity=a.severity.value if a.severity else None,
            severity_raw=a.severity_raw,
            rule_id=a.rule_id,
            rule_description=a.rule_description,
            host=a.agent_name or a.agent_id,
            source_ip=a.source_ip,
            source=a.source,
            is_demo=is_demo_record(a),
        )
        for a in page.alerts
    ]
    return AlertList(total=page.total, limit=page.limit, offset=page.offset, rows=rows)
