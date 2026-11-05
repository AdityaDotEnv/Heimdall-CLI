"""Alert retrieval, counting and pagination (issue #153, QoL#2).

The defect this closes: roughly 1,030 alerts in the database while the
application showed a fraction of them. Two causes are possible and both are
guarded here --- a display limit that cannot be raised, and a "count" that is
really the page size.

The heaviest test is the one about ties. `ORDER BY ts DESC` is not a total
order when alerts share a timestamp, and bursts of alerts share timestamps
constantly, so paging over it skips and duplicates rows. That failure is
invisible: every page looks plausible on its own.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from src.models.alert import Alert, Severity
from src.wazuh.storage import (
    DEFAULT_PAGE_SIZE,
    AlertQuery,
    AlertStore,
    StorageError,
    _redact_dsn,
)

START = datetime(2026, 2, 2, 9, 0, tzinfo=timezone.utc)


def make_alert(
    index: int,
    *,
    ts: datetime | None = None,
    severity: Severity = Severity.MEDIUM,
    source: str = "wazuh",
    host: str = "wk-01",
    ip: str = "198.51.100.5",
    user: str = "alice",
    rule: str = "5503",
) -> Alert:
    return Alert(
        id=f"alert-{index:05d}",
        ts=ts if ts is not None else START + timedelta(seconds=index),
        severity=severity,
        severity_raw=10,
        rule_id=rule,
        rule_description=f"synthetic alert {index}",
        agent_id="001",
        agent_name=host,
        source_ip=ip,
        user=user,
        source=source,
    )


@pytest.fixture
def store(tmp_path) -> AlertStore:
    return AlertStore(dsn=f"sqlite:///{tmp_path / 'alerts.db'}")


def seed(store: AlertStore, alerts) -> int:
    return store.save_all(list(alerts))


# ── The reported defect: a large table must come back whole ─────────────────


@pytest.fixture(scope="module")
def big_store(tmp_path_factory) -> AlertStore:
    """A store holding more alerts than the original defect displayed."""
    path = tmp_path_factory.mktemp("big") / "alerts.db"
    store = AlertStore(dsn=f"sqlite:///{path}")
    store.save_all([make_alert(i) for i in range(1030)])
    return store


def test_a_thousand_alerts_are_all_counted(big_store):
    """Acceptance criterion: a database of at least 1,030 alerts reads correctly."""
    assert big_store.count() == 1030


def test_the_application_count_matches_direct_sql(big_store):
    """Acceptance criterion: application counts match equivalent SQL counts."""
    with big_store.engine.connect() as conn:
        sql_count = conn.execute(text("SELECT count(*) FROM alerts")).scalar_one()
    assert big_store.count() == sql_count == 1030


def test_more_than_twenty_five_can_be_retrieved(big_store):
    """Acceptance criterion: `alerts [count]` can retrieve more than 25 records."""
    for requested in (26, 100, 500, 1030):
        page = big_store.page(limit=requested)
        assert len(page.alerts) == requested, f"asked for {requested}"


def test_no_limit_returns_everything(big_store):
    page = big_store.page(limit=None)
    assert len(page.alerts) == 1030
    assert page.has_more is False


def test_a_page_reports_the_real_total_not_the_page_size(big_store):
    """This is the defect, stated as an assertion."""
    page = big_store.page(limit=25)
    assert len(page.alerts) == 25
    assert page.total == 1030
    assert page.has_more is True
    assert "of 1030" in page.summary()


def test_iter_all_yields_every_row_exactly_once(big_store):
    seen = [alert.id for alert in big_store.iter_all(batch_size=137)]
    assert len(seen) == 1030
    assert len(set(seen)) == 1030


# ── Pagination must not skip or duplicate ───────────────────────────────────


def test_paging_covers_every_row_without_repeats(big_store):
    """Acceptance criterion: pagination does not skip or duplicate records."""
    collected: list[str] = []
    offset = 0
    while True:
        page = big_store.page(limit=100, offset=offset)
        if not page.alerts:
            break
        collected.extend(alert.id for alert in page.alerts)
        offset = page.offset + len(page.alerts)
        if not page.has_more:
            break

    assert len(collected) == 1030, "every row must appear"
    assert len(set(collected)) == 1030, "no row may appear twice"


def test_paging_is_stable_when_every_timestamp_is_identical(tmp_path):
    """The real trap: `ORDER BY ts` alone is not a total order.

    Every alert here shares one timestamp, which is what a burst of failed
    logins looks like. Without a tiebreaker the database may order tied rows
    differently between queries, and paging silently loses and repeats rows.
    """
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'ties.db'}")
    store.save_all([make_alert(i, ts=START) for i in range(300)])

    collected: list[str] = []
    for offset in range(0, 300, 25):
        collected.extend(a.id for a in store.page(limit=25, offset=offset).alerts)

    assert len(collected) == 300
    assert len(set(collected)) == 300, "tied timestamps must still page cleanly"


def test_repeated_identical_queries_return_the_same_order(tmp_path):
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'stable.db'}")
    store.save_all([make_alert(i, ts=START) for i in range(60)])
    first = [a.id for a in store.page(limit=30).alerts]
    second = [a.id for a in store.page(limit=30).alerts]
    assert first == second


def test_offset_past_the_end_is_empty_not_an_error(big_store):
    page = big_store.page(limit=10, offset=5000)
    assert page.alerts == []
    assert page.total == 1030
    assert page.has_more is False
    assert page.next_offset is None


def test_a_negative_offset_is_refused(store):
    with pytest.raises(ValueError, match="offset must not be negative"):
        store.page(offset=-1)


def test_shown_range_is_one_based(big_store):
    page = big_store.page(limit=10, offset=20)
    assert page.shown_range == (21, 30)
    assert "21-30 of 1030" in page.summary()


# ── Filters, and counts that respect them ───────────────────────────────────


def test_severity_filter_narrows_both_rows_and_total(store):
    seed(store, [make_alert(i, severity=Severity.CRITICAL) for i in range(5)])
    seed(store, [make_alert(100 + i, severity=Severity.LOW) for i in range(7)])

    page = store.page(AlertQuery(severity="critical"), limit=100)
    assert len(page.alerts) == 5
    assert page.total == 5, "the total must reflect the filter, not the table"
    assert store.count(AlertQuery(severity="critical")) == 5
    assert store.count() == 12


def test_severity_filter_accepts_several_values(store):
    seed(store, [make_alert(i, severity=Severity.CRITICAL) for i in range(3)])
    seed(store, [make_alert(10 + i, severity=Severity.HIGH) for i in range(4)])
    seed(store, [make_alert(20 + i, severity=Severity.LOW) for i in range(5)])
    assert store.count(AlertQuery(severity=["critical", "high"])) == 7


def test_severity_filter_is_case_insensitive(store):
    seed(store, [make_alert(i, severity=Severity.CRITICAL) for i in range(3)])
    assert store.count(AlertQuery(severity="CRITICAL")) == 3


def test_source_filter(store):
    seed(store, [make_alert(i, source="wazuh") for i in range(4)])
    seed(store, [make_alert(10 + i, source="journalctl") for i in range(6)])
    assert store.count(AlertQuery(source="journalctl")) == 6


def test_host_filter_matches_name_or_agent_id(store):
    seed(store, [make_alert(i, host="web-01") for i in range(3)])
    seed(store, [make_alert(10 + i, host="db-01") for i in range(2)])
    assert store.count(AlertQuery(host="web-01")) == 3
    assert store.count(AlertQuery(host="001")) == 5, "agent_id must also match"


def test_time_window_filter_is_half_open(store):
    seed(store, [make_alert(i, ts=START + timedelta(minutes=i)) for i in range(10)])
    window = AlertQuery(since=START + timedelta(minutes=2), until=START + timedelta(minutes=5))
    assert store.count(window) == 3, "since is inclusive, until exclusive"


def test_a_naive_since_bound_is_treated_as_utc(store):
    """A naive bound must not be interpreted in some session timezone."""
    seed(store, [make_alert(i, ts=START + timedelta(minutes=i)) for i in range(10)])
    naive = (START + timedelta(minutes=5)).replace(tzinfo=None)
    assert store.count(AlertQuery(since=naive)) == store.count(
        AlertQuery(since=START + timedelta(minutes=5))
    )


def test_filters_combine_as_and(store):
    seed(store, [make_alert(i, severity=Severity.CRITICAL, host="web-01") for i in range(3)])
    seed(store, [make_alert(10 + i, severity=Severity.CRITICAL, host="db-01") for i in range(4)])
    assert store.count(AlertQuery(severity="critical", host="web-01")) == 3


def test_an_empty_query_means_everything(store):
    seed(store, [make_alert(i) for i in range(6)])
    assert AlertQuery().is_empty is True
    assert store.count(AlertQuery()) == 6


def test_query_describes_itself_for_headers():
    described = AlertQuery(severity="critical", host="web-01").describe()
    assert "critical" in described and "web-01" in described
    assert AlertQuery().describe() == "no filter"


# ── Sorting ─────────────────────────────────────────────────────────────────


def test_default_order_is_newest_first(store):
    seed(store, [make_alert(i, ts=START + timedelta(minutes=i)) for i in range(5)])
    ids = [a.id for a in store.page(limit=5).alerts]
    assert ids == sorted(ids, reverse=True)


def test_ascending_order_is_available(store):
    seed(store, [make_alert(i, ts=START + timedelta(minutes=i)) for i in range(5)])
    stamps = [a.ts for a in store.page(limit=5, descending=False).alerts]
    assert stamps == sorted(stamps)


def test_sorting_by_another_column(store):
    seed(store, [make_alert(i, host=f"host-{4 - i}") for i in range(5)])
    names = [a.agent_name for a in store.page(limit=5, order_by="agent_name", descending=False).alerts]
    assert names == sorted(names)


def test_an_unknown_sort_column_is_refused(store):
    """The sort key arrives from a CLI argument, so it is an allow-list."""
    with pytest.raises(ValueError, match="cannot sort by"):
        store.page(order_by="'; DROP TABLE alerts; --")


# ── Back-compatibility and non-destruction ──────────────────────────────────


def test_recent_still_behaves_as_before(store):
    seed(store, [make_alert(i, ts=START + timedelta(minutes=i)) for i in range(10)])
    recent = store.recent(limit=3)
    assert len(recent) == 3
    assert recent[0].ts > recent[-1].ts


def test_recent_with_a_severity_filter(store):
    seed(store, [make_alert(i, severity=Severity.HIGH) for i in range(4)])
    seed(store, [make_alert(10 + i, severity=Severity.LOW) for i in range(4)])
    assert len(store.recent(limit=10, severity="high")) == 4


def test_recent_of_zero_is_empty(store):
    seed(store, [make_alert(i) for i in range(3)])
    assert store.recent(limit=0) == []


def test_reading_never_deletes_anything(big_store):
    """Acceptance criterion: no existing user data is deleted or recreated."""
    before = big_store.count()
    big_store.page(limit=50)
    list(big_store.iter_all(batch_size=100))
    big_store.count(AlertQuery(severity="critical"))
    big_store.describe_backend()
    assert big_store.count() == before


def test_the_default_page_size_is_not_a_cap(big_store):
    assert DEFAULT_PAGE_SIZE == len(big_store.page().alerts)
    assert len(big_store.page(limit=DEFAULT_PAGE_SIZE * 4).alerts) == DEFAULT_PAGE_SIZE * 4


# ── Failure reporting ───────────────────────────────────────────────────────


def test_a_database_failure_is_reported_as_a_storage_error(store):
    """Acceptance criterion: database failures are clearly reported."""
    with store.engine.begin() as conn:
        conn.execute(text("DROP TABLE alerts"))

    with pytest.raises(StorageError) as caught:
        store.count()
    message = str(caught.value)
    assert "alert database query failed" in message
    assert "sqlite" in message, "the message must name the database it tried"


def test_describe_backend_reports_the_target(store):
    """"Where did my alerts go" starts with "which database are we reading"."""
    info = store.describe_backend()
    assert info["dialect"] == "sqlite"
    assert "alerts" in info["tables"]
    assert info["alert_count"] == 0


def test_describe_backend_reports_an_error_instead_of_raising(store):
    with store.engine.begin() as conn:
        conn.execute(text("DROP TABLE alerts"))
    assert "error" in store.describe_backend()


@pytest.mark.parametrize(
    "dsn,expected_absent",
    [
        ("postgresql://heimdall:s3cret@localhost:5432/alerts", "s3cret"),
        ("postgresql+psycopg://u:p@db.internal/alerts", "p@db"),
    ],
)
def test_a_printed_dsn_never_carries_the_password(dsn, expected_absent):
    redacted = _redact_dsn(dsn)
    assert expected_absent not in redacted
    assert "***" in redacted


def test_a_dsn_without_credentials_is_unchanged():
    assert _redact_dsn("sqlite:///alerts.db") == "sqlite:///alerts.db"
