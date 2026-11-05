"""Operating mode and demo-data isolation (issue #152, QoL#1).

The failure this guards against is synthetic events reaching the operational
database, or an operator reading a demo verdict as a real finding. Either is
worse than having no demo at all, so most of these tests are about isolation
and about the mode being impossible to miss.
"""

from __future__ import annotations

import json

import pytest

from src.demo.mode import (
    DEMO_SOURCE_PREFIX,
    DEMO_SCHEMA,
    DataProvenance,
    DemoIsolationError,
    ModeState,
    OperatingMode,
    assert_isolated,
    demo_dsn,
    demo_requested_from_environment,
    demo_source,
    enter_demo_mode,
    is_demo_record,
    leave_demo_mode,
)


# ── The mode is unmistakable ────────────────────────────────────────────────


def test_the_labels_are_unmistakable():
    """The issue asks for a prominent indicator, not a text footnote."""
    assert OperatingMode.NORMAL.label == "NORMAL MODE"
    assert OperatingMode.DEMO.label == "DEMO MODE — SYNTHETIC DATA"


def test_demo_mode_is_amber_and_normal_is_blue():
    assert "yellow" in OperatingMode.DEMO.style
    assert "blue" in OperatingMode.NORMAL.style
    assert "yellow" in OperatingMode.DEMO.prompt_style
    assert "blue" in OperatingMode.NORMAL.prompt_style


def test_a_fresh_session_is_in_normal_mode():
    state = ModeState()
    assert state.mode is OperatingMode.NORMAL
    assert state.is_demo is False
    assert "NORMAL MODE" in state.status_line()


def test_the_status_line_names_the_running_demo():
    state = ModeState()
    enter_demo_mode(state, demo="phishing-credential")
    line = state.status_line()
    assert "DEMO MODE — SYNTHETIC DATA" in line
    assert "phishing-credential" in line


def test_the_banner_names_the_running_demo():
    state = ModeState()
    enter_demo_mode(state, demo="ransomware")
    assert "ransomware" in state.banner
    assert "DEMO MODE" in state.banner


# ── Transitions are explicit and recorded ───────────────────────────────────


def test_entering_demo_mode_reports_what_changed():
    state = ModeState()
    transition = enter_demo_mode(state, demo="benign-activity")
    assert transition.changed is True
    assert transition.previous is OperatingMode.NORMAL
    assert transition.current is OperatingMode.DEMO
    assert "isolated storage" in transition.detail


def test_leaving_demo_mode_reports_what_changed():
    state = ModeState()
    enter_demo_mode(state)
    transition = leave_demo_mode(state)
    assert transition.changed is True
    assert transition.current is OperatingMode.NORMAL
    assert "NORMAL MODE" in transition.detail


def test_entering_twice_is_not_a_second_transition():
    state = ModeState()
    enter_demo_mode(state, demo="a")
    second = enter_demo_mode(state, demo="b")
    assert second.changed is False
    assert state.active_demo == "b", "the running scenario still updates"


def test_leaving_when_already_normal_changes_nothing():
    transition = leave_demo_mode(ModeState())
    assert transition.changed is False
    assert "already in normal mode" in transition.detail


def test_every_transition_is_recorded():
    """The issue forbids silent mode changes; the history is the evidence."""
    state = ModeState()
    enter_demo_mode(state, demo="x")
    leave_demo_mode(state)
    assert len(state.history) == 2
    assert "entered demo mode" in state.history[0]
    assert "returned to normal mode" in state.history[1]


def test_leaving_clears_the_active_demo():
    state = ModeState()
    enter_demo_mode(state, demo="x")
    leave_demo_mode(state)
    assert state.active_demo is None
    assert state.entered_at is None


def test_the_state_serialises():
    state = ModeState()
    enter_demo_mode(state, demo="x")
    payload = state.to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["is_demo"] is True
    assert payload["label"] == "DEMO MODE — SYNTHETIC DATA"


# ── Storage isolation: the primary defence ──────────────────────────────────


def test_a_sqlite_demo_database_is_a_sibling_file():
    assert demo_dsn("sqlite:///alerts.db") == "sqlite:///alerts-demo.db"
    assert demo_dsn("sqlite:////var/lib/heimdall/alerts.db") == (
        "sqlite:////var/lib/heimdall/alerts-demo.db"
    )


def test_a_sqlite_path_without_an_extension_still_derives():
    assert demo_dsn("sqlite:///alerts") == "sqlite:///alerts-demo"


def test_a_postgres_demo_database_is_a_separate_schema():
    derived = demo_dsn("postgresql://u:p@host/heimdall")
    assert DEMO_SCHEMA in derived
    assert "search_path" in derived
    assert derived != "postgresql://u:p@host/heimdall"


def test_a_postgres_dsn_with_existing_parameters_appends():
    derived = demo_dsn("postgresql://u:p@host/heimdall?sslmode=require")
    assert "sslmode=require" in derived
    assert "&options=" in derived


def test_an_unknown_database_is_refused_rather_than_shared():
    """No isolation strategy means no demo, not a shared store."""
    with pytest.raises(DemoIsolationError, match="no isolation strategy"):
        demo_dsn("mysql://u:p@host/heimdall")


def test_an_empty_dsn_gets_a_demo_default():
    assert demo_dsn("") == "sqlite:///heimdall-demo.db"


def test_an_in_memory_dsn_is_already_isolated():
    """Each in-memory connection is its own database."""
    assert demo_dsn("sqlite:///:memory:") == "sqlite:///:memory:"


@pytest.mark.parametrize("operational", [
    "sqlite:///alerts.db",
    "sqlite:////var/lib/heimdall/alerts.db",
    "postgresql://u:p@host/heimdall",
])
def test_the_derived_dsn_is_never_the_operational_one(operational):
    """The whole guarantee, as one assertion."""
    assert demo_dsn(operational) != operational


def test_assert_isolated_refuses_an_identical_dsn():
    with pytest.raises(DemoIsolationError, match="same as the operational one"):
        assert_isolated("sqlite:///alerts.db", "sqlite:///alerts.db")


def test_assert_isolated_refuses_an_empty_demo_dsn():
    with pytest.raises(DemoIsolationError, match="no demo database"):
        assert_isolated("sqlite:///alerts.db", "")


def test_assert_isolated_accepts_a_distinct_dsn():
    assert_isolated("sqlite:///alerts.db", "sqlite:///alerts-demo.db")


def test_assert_isolated_allows_two_in_memory_databases():
    assert_isolated("sqlite:///:memory:", "sqlite:///:memory:")


# ── Self-labelling: the second line of defence ──────────────────────────────


def test_a_demo_source_carries_the_prefix():
    assert demo_source("phishing-credential") == "demo:phishing-credential"
    assert demo_source("multi stage").startswith(DEMO_SOURCE_PREFIX)


def test_the_prefix_is_not_applied_twice():
    assert demo_source("demo:already") == "demo:already"


def test_an_empty_name_still_produces_a_prefixed_source():
    assert demo_source("").startswith(DEMO_SOURCE_PREFIX)


@pytest.mark.parametrize("source,expected", [
    ("demo:ransomware", True),
    ("wazuh", False),
    ("journalctl", False),
    ("", False),
    (None, False),
])
def test_demo_records_are_recognisable_from_the_source(source, expected):
    assert is_demo_record(source) is expected


def test_a_demo_alert_object_is_recognisable():
    from datetime import datetime, timezone

    from src.models.alert import Alert, Severity

    demo = Alert(
        id="d1", ts=datetime(2026, 7, 1, tzinfo=timezone.utc),
        severity=Severity.HIGH, source="demo:ransomware",
    )
    real = Alert(
        id="r1", ts=datetime(2026, 7, 1, tzinfo=timezone.utc),
        severity=Severity.HIGH, source="wazuh",
    )
    assert is_demo_record(demo) is True
    assert is_demo_record(real) is False


def test_a_dict_alert_is_recognisable():
    assert is_demo_record({"source": "demo:x"}) is True
    assert is_demo_record({"source": "wazuh"}) is False


# ── Provenance ──────────────────────────────────────────────────────────────


def test_every_provenance_has_a_caution():
    """The issue requires synthetic, replayed and live kept distinct."""
    for provenance in DataProvenance:
        assert provenance.caution


def test_synthetic_says_it_is_not_real_telemetry():
    assert "not real telemetry" in DataProvenance.SYNTHETIC.caution


def test_replayed_says_it_is_historical():
    assert "historical" in DataProvenance.REPLAYED.caution


def test_controlled_live_warns_the_host_is_in_scope():
    """Real telemetry, so an operator must know the host is real."""
    assert "real telemetry" in DataProvenance.CONTROLLED_LIVE.caution


# ── The launch flag ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("value,expected", [
    ("1", True), ("true", True), ("TRUE", True), ("yes", True), ("on", True),
    ("0", False), ("false", False), ("", False), ("maybe", False),
])
def test_the_launch_flag_is_read_from_the_environment(monkeypatch, value, expected):
    monkeypatch.setenv("HEIMDALL_DEMO", value)
    assert demo_requested_from_environment() is expected


def test_without_the_flag_the_session_is_normal(monkeypatch):
    monkeypatch.delenv("HEIMDALL_DEMO", raising=False)
    assert demo_requested_from_environment() is False
