"""The `alerts` REPL command: argument parsing and rendering (#153, QoL#2).

The data layer is covered in `tests/test_alert_pagination.py`. These cover the
surface an operator actually types, where the original defect was visible: a
count that could not be raised, and a header that reported the page size as if
it were the total.

A mistyped argument raises rather than falling back to the default. Silently
using the default is how `alerts 100O` becomes "the database only has 20
alerts".
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent.__main__ import ALERTS_DEFAULT_LIMIT, _query_alerts, _render_alerts
from src.models.alert import Alert, Severity
from src.wazuh.storage import AlertStore

START = datetime(2026, 2, 2, 9, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def store(tmp_path_factory) -> AlertStore:
    path = tmp_path_factory.mktemp("cmd") / "alerts.db"
    store = AlertStore(dsn=f"sqlite:///{path}")
    store.save_all([
        Alert(
            id=f"alert-{i:05d}",
            ts=START + timedelta(seconds=i),
            severity=Severity.CRITICAL if i % 10 == 0 else Severity.MEDIUM,
            severity_raw=12,
            rule_id="5503",
            rule_description=f"synthetic alert {i}",
            agent_id="001",
            agent_name="wk-01",
            source_ip="198.51.100.5",
            user="alice",
        )
        for i in range(200)
    ])
    return store


# ── Parsing ─────────────────────────────────────────────────────────────────


def test_a_bare_alerts_uses_the_display_default(store):
    page = _query_alerts(store, [])
    assert len(page.alerts) == ALERTS_DEFAULT_LIMIT
    assert page.total == 200, "the total is the table, not the page"


def test_a_count_above_the_default_is_honoured(store):
    """Acceptance criterion: more than 25 records can be retrieved."""
    for requested in (26, 50, 199):
        assert len(_query_alerts(store, [str(requested)]).alerts) == requested


def test_all_returns_every_row(store):
    page = _query_alerts(store, ["all"])
    assert len(page.alerts) == 200
    assert page.has_more is False


def test_offset_pages_forward(store):
    first = _query_alerts(store, ["50"])
    second = _query_alerts(store, ["50", "--offset", "50"])
    assert len(second.alerts) == 50
    assert not ({a.id for a in first.alerts} & {a.id for a in second.alerts})


def test_offset_shorthand(store):
    assert _query_alerts(store, ["10", "-o", "5"]).offset == 5


def test_paging_the_whole_table_through_the_command_loses_nothing(store):
    seen: list[str] = []
    offset = 0
    while True:
        page = _query_alerts(store, ["40", "--offset", str(offset)])
        if not page.alerts:
            break
        seen.extend(a.id for a in page.alerts)
        offset += len(page.alerts)
        if not page.has_more:
            break
    assert len(seen) == len(set(seen)) == 200


@pytest.mark.parametrize("args", [["notanumber"], ["12x"], ["1oo"]])
def test_a_mistyped_count_is_an_error_not_a_silent_default(store, args):
    with pytest.raises(ValueError, match="expected a count or 'all'"):
        _query_alerts(store, args)


@pytest.mark.parametrize("args", [["0"], ["0", "--offset", "0"]])
def test_a_zero_count_is_refused(store, args):
    with pytest.raises(ValueError, match="at least 1"):
        _query_alerts(store, args)


def test_a_negative_count_reads_as_an_unknown_option(store):
    """`alerts -5` is a typo, and the message should point at the usage."""
    with pytest.raises(ValueError, match="unknown option"):
        _query_alerts(store, ["-5"])


def test_offset_without_a_value_is_an_error(store):
    with pytest.raises(ValueError, match="--offset needs a number"):
        _query_alerts(store, ["10", "--offset"])


def test_a_mistyped_offset_is_an_error(store):
    with pytest.raises(ValueError, match="--offset expects a number"):
        _query_alerts(store, ["10", "--offset", "abc"])


def test_a_negative_offset_is_refused(store):
    with pytest.raises(ValueError, match="must not be negative"):
        _query_alerts(store, ["10", "--offset", "-3"])


def test_an_unknown_option_names_itself(store):
    with pytest.raises(ValueError, match="unknown option"):
        _query_alerts(store, ["--nope"])


# ── Rendering ───────────────────────────────────────────────────────────────


def _render_to_text(page) -> str:
    """Render with a wide console so nothing is truncated mid-number."""
    from agent import __main__ as agent_main
    from rich.console import Console

    recording = Console(record=True, width=200)
    original = agent_main.console
    agent_main.console = recording
    try:
        _render_alerts(page)
    finally:
        agent_main.console = original
    return recording.export_text()


def test_the_header_reports_the_real_total_not_the_page_size(store):
    """The defect, as an assertion on what reaches the screen."""
    text = _render_to_text(_query_alerts(store, ["25"]))
    assert "of 200" in text
    assert "1-25 of 200" in text


def test_the_row_numbers_continue_across_pages(store):
    """An operator paging forward should not see row 1 twice."""
    text = _render_to_text(_query_alerts(store, ["10", "--offset", "40"]))
    assert "41" in text
    assert "41-50 of 200" in text


def test_a_further_page_is_offered_when_more_remain(store):
    text = _render_to_text(_query_alerts(store, ["10"]))
    assert "--offset 10" in text


def test_no_further_page_is_offered_on_the_last_one(store):
    text = _render_to_text(_query_alerts(store, ["all"]))
    assert "Next page" not in text


def test_an_empty_result_says_so_with_the_total(tmp_path):
    empty = AlertStore(dsn=f"sqlite:///{tmp_path / 'empty.db'}")
    text = _render_to_text(_query_alerts(empty, []))
    assert "no alerts match" in text


def test_the_table_shows_the_fields_an_analyst_triages_on(store):
    text = _render_to_text(_query_alerts(store, ["5"]))
    for expected in ("timestamp", "severity", "rule", "host", "source IP", "description"):
        assert expected in text
    assert "wk-01" in text
    assert "198.51.100.5" in text
