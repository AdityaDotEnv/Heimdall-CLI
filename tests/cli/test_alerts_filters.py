"""`alerts` filter flags (issue #154, QoL#3).

The commands the issue requires: `alerts --severity`, `--source`, `--since`,
`--host`. Parsing is tested separately from querying because a dropped filter
and an empty table look identical from a terminal — which is the same symptom
as the defect in #153.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent.__main__ import ALERTS_DEFAULT_LIMIT, parse_alerts_args, parse_duration
from src.models.alert import Alert, Severity
from src.wazuh.storage import AlertStore

NOW = datetime(2026, 2, 2, 12, 0, tzinfo=timezone.utc)


# ── Durations ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("raw,expected", [
    ("30s", timedelta(seconds=30)),
    ("15m", timedelta(minutes=15)),
    ("1h", timedelta(hours=1)),
    ("24h", timedelta(hours=24)),
    ("7d", timedelta(days=7)),
    ("2w", timedelta(weeks=2)),
    ("90min", timedelta(minutes=90)),
    ("3days", timedelta(days=3)),
])
def test_durations_parse(raw, expected):
    assert parse_duration(raw) == expected


def test_a_duration_is_case_insensitive():
    assert parse_duration("1H") == parse_duration("1h")


def test_a_bare_number_is_refused_rather_than_assuming_a_unit():
    """`--since 30` meaning seconds when minutes were meant returns nothing."""
    with pytest.raises(ValueError, match="needs a unit"):
        parse_duration("30")


@pytest.mark.parametrize("raw", ["5x", "1 fortnight", "abc", ""])
def test_an_unparseable_duration_is_refused(raw):
    with pytest.raises(ValueError):
        parse_duration(raw)


# ── Flags ───────────────────────────────────────────────────────────────────


def test_no_arguments_gives_the_display_default_and_no_filter():
    query, limit, offset = parse_alerts_args([], now=NOW)
    assert (limit, offset) == (ALERTS_DEFAULT_LIMIT, 0)
    assert query.is_empty


def test_severity_flag():
    query, _l, _o = parse_alerts_args(["--severity", "critical"], now=NOW)
    assert query.severity == ["critical"]


def test_severity_accepts_a_comma_separated_list():
    """An analyst wants "critical and high", not two commands."""
    query, _l, _o = parse_alerts_args(["--severity", "critical,high"], now=NOW)
    assert query.severity == ["critical", "high"]


def test_severity_tolerates_spaces_in_the_list():
    query, _l, _o = parse_alerts_args(["--severity", "critical, high"], now=NOW)
    assert query.severity == ["critical", "high"]


def test_source_flag():
    query, _l, _o = parse_alerts_args(["--source", "wazuh"], now=NOW)
    assert query.source == "wazuh"


def test_host_flag():
    query, _l, _o = parse_alerts_args(["--host", "web-01"], now=NOW)
    assert query.host == "web-01"


def test_user_and_source_ip_flags():
    query, _l, _o = parse_alerts_args(
        ["--user", "alice", "--source-ip", "198.51.100.7"], now=NOW
    )
    assert query.user == "alice"
    assert query.source_ip == "198.51.100.7"


def test_rule_flag():
    query, _l, _o = parse_alerts_args(["--rule", "5503"], now=NOW)
    assert query.rule_id == "5503"


def test_since_is_relative_to_now():
    query, _l, _o = parse_alerts_args(["--since", "2h"], now=NOW)
    assert query.since == NOW - timedelta(hours=2)


def test_filters_combine_with_a_count_and_an_offset():
    query, limit, offset = parse_alerts_args(
        ["50", "--severity", "critical", "--host", "web-01", "--since", "1h", "--offset", "10"],
        now=NOW,
    )
    assert (limit, offset) == (50, 10)
    assert query.severity == ["critical"]
    assert query.host == "web-01"
    assert query.since == NOW - timedelta(hours=1)


def test_all_combines_with_filters():
    query, limit, _o = parse_alerts_args(["all", "--severity", "high"], now=NOW)
    assert limit is None
    assert query.severity == ["high"]


def test_flags_are_case_insensitive():
    query, _l, _o = parse_alerts_args(["--SEVERITY", "critical"], now=NOW)
    assert query.severity == ["critical"]


@pytest.mark.parametrize("flag", ["--severity", "--source", "--host", "--user", "--source-ip", "--rule", "--since"])
def test_every_value_flag_requires_a_value(flag):
    with pytest.raises(ValueError, match="needs a"):
        parse_alerts_args([flag], now=NOW)


def test_an_unknown_flag_is_refused_with_the_usage():
    """A silently dropped filter reads as "no matching alerts"."""
    with pytest.raises(ValueError, match="unknown option"):
        parse_alerts_args(["--sevrity", "critical"], now=NOW)


def test_the_error_shows_the_whole_usage():
    with pytest.raises(ValueError) as caught:
        parse_alerts_args(["--nope"], now=NOW)
    message = str(caught.value)
    assert "--severity" in message and "--since" in message


def test_the_query_describes_itself():
    query, _l, _o = parse_alerts_args(["--severity", "critical", "--host", "web-01"], now=NOW)
    described = query.describe()
    assert "critical" in described and "web-01" in described


# ── End to end against a store ──────────────────────────────────────────────


@pytest.fixture
def store(tmp_path) -> AlertStore:
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'alerts.db'}")
    alerts = []
    for index in range(30):
        alerts.append(
            Alert(
                id=f"alert-{index:04d}",
                ts=NOW - timedelta(minutes=index * 10),
                severity=Severity.CRITICAL if index % 3 == 0 else Severity.LOW,
                severity_raw=12,
                rule_id="5503" if index % 2 == 0 else "5710",
                rule_description=f"alert {index}",
                agent_id="001",
                agent_name="web-01" if index % 2 == 0 else "db-01",
                source_ip="198.51.100.7",
                user="alice" if index % 5 == 0 else "bob",
                source="wazuh" if index % 4 else "journalctl",
            )
        )
    store.save_all(alerts)
    return store


def _run(store, args):
    from agent.__main__ import _query_alerts

    return _query_alerts(store, args, now=NOW)


def test_severity_filter_reaches_the_database(store):
    page = _run(store, ["all", "--severity", "critical"])
    assert page.total == 10
    assert all(a.severity is Severity.CRITICAL for a in page.alerts)


def test_host_filter_reaches_the_database(store):
    page = _run(store, ["all", "--host", "db-01"])
    assert page.total == 15
    assert {a.agent_name for a in page.alerts} == {"db-01"}


def test_since_filter_reaches_the_database(store):
    """Alerts are 10 minutes apart, so the last hour is 7 of them."""
    page = _run(store, ["all", "--since", "1h"])
    assert page.total == 7


def test_source_filter_reaches_the_database(store):
    page = _run(store, ["all", "--source", "journalctl"])
    assert page.total == 8
    assert {a.source for a in page.alerts} == {"journalctl"}


def test_filters_narrow_the_total_not_just_the_page(store):
    page = _run(store, ["5", "--severity", "critical"])
    assert len(page.alerts) == 5
    assert page.total == 10, "the total must reflect the filter"


def test_combined_filters_are_an_and(store):
    page = _run(store, ["all", "--severity", "critical", "--host", "web-01"])
    assert 0 < page.total < 10
    assert all(
        a.severity is Severity.CRITICAL and a.agent_name == "web-01" for a in page.alerts
    )


def test_a_filter_matching_nothing_says_so(store):
    page = _run(store, ["all", "--host", "does-not-exist"])
    assert page.total == 0
    assert "no alerts match" in page.summary()
    assert "does-not-exist" in page.summary(), "the filter must be named"
