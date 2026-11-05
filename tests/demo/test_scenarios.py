"""The demonstration registry and runner (issue #152, QoL#1).

Acceptance criteria covered here: `demo --list` shows every registered
scenario, `demo <name>` runs it, an unknown name errors usefully, the run uses
the real orchestration, results are reproducible, and demo data cannot
contaminate operational data.

The reproducibility test is the one worth reading: a demonstration that changes
its verdict between rehearsal and performance is not a demonstration.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.demo.mode import DataProvenance, ModeState, OperatingMode, is_demo_record
from src.demo.registry import (
    DemoCategory,
    DemoRegistry,
    DemoScenario,
    Dependency,
    binary_dependency,
)
from src.demo.runner import DemoOutcome, DemoRunError, run_demo
from src.demo.scenarios import build_demo_registry

OPERATIONAL = "sqlite:///alerts.db"


@pytest.fixture(scope="module")
def registry() -> DemoRegistry:
    return build_demo_registry()


# ── The registry ────────────────────────────────────────────────────────────


def test_scenarios_are_registered(registry):
    assert len(registry) >= 7


def test_every_category_the_issue_asks_for_is_covered(registry):
    """Benign, suspicious, malicious, incident, forensic, degraded."""
    covered = {scenario.category for scenario in registry.scenarios}
    for required in (
        DemoCategory.BENIGN, DemoCategory.SUSPICIOUS, DemoCategory.MALICIOUS,
        DemoCategory.INCIDENT, DemoCategory.FORENSIC, DemoCategory.DEGRADED,
    ):
        assert required in covered, f"no {required.value} scenario"


def test_every_scenario_is_fully_described(registry):
    """`demo --list` must be able to show all of this."""
    for scenario in registry.scenarios:
        assert scenario.description
        assert scenario.expected_severity
        assert scenario.demonstrates
        assert isinstance(scenario.provenance, DataProvenance)
        assert scenario.handler is not None
        assert scenario.results_path


def test_a_scenario_without_a_handler_cannot_be_registered():
    """Only scenarios that actually run may be listed."""
    empty = DemoRegistry()
    with pytest.raises(ValueError, match="only scenarios that can actually run"):
        empty.register(
            DemoScenario(
                name="aspirational", description="d", category=DemoCategory.BENIGN,
                expected_severity="low", provenance=DataProvenance.SYNTHETIC,
            )
        )


def test_a_duplicate_name_is_refused():
    empty = DemoRegistry()
    scenario = DemoScenario(
        name="one", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        handler=lambda ctx: None,
    )
    empty.register(scenario)
    with pytest.raises(ValueError, match="already registered"):
        empty.register(scenario)


def test_names_resolve_case_insensitively(registry):
    assert registry.resolve("RANSOMWARE") is registry.resolve("ransomware")


def test_an_unknown_name_resolves_to_none(registry):
    assert registry.resolve("not-a-demo") is None


def test_a_near_miss_is_suggested(registry):
    """Acceptance criterion: unknown names return a useful error."""
    assert "ransomware" in registry.suggest("ransomware-x")
    assert "benign-activity" in registry.suggest("benign")


def test_the_listing_covers_every_field_the_issue_names(registry):
    for entry in registry.listing():
        for field in (
            "name", "description", "category", "expected_severity", "provenance",
            "duration_seconds", "dependencies", "runnable",
        ):
            assert field in entry, f"missing {field}"


def test_the_listing_serialises(registry):
    json.loads(json.dumps(registry.listing(), default=str))


def test_the_listing_reports_provenance_distinctly(registry):
    """Synthetic, replayed and controlled-live must be distinguishable."""
    for entry in registry.listing():
        assert entry["provenance"] in {p.value for p in DataProvenance}
        assert entry["provenance_caution"]


def test_no_controlled_live_scenario_is_registered(registry):
    """That needs the lab in #156; listing it first would be a lie."""
    assert all(
        scenario.provenance is not DataProvenance.CONTROLLED_LIVE
        for scenario in registry.scenarios
    )


# ── Dependencies are checked before running ─────────────────────────────────


def test_a_missing_required_dependency_makes_a_scenario_unrunnable():
    scenario = DemoScenario(
        name="needs-thing", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        dependencies=(binary_dependency("definitely-not-installed-xyz"),),
        handler=lambda ctx: None,
    )
    runnable, notes = scenario.check_dependencies()
    assert runnable is False
    assert any("required but unavailable" in note for note in notes)


def test_a_missing_optional_dependency_degrades_rather_than_blocks():
    scenario = DemoScenario(
        name="degrades", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        dependencies=(binary_dependency("definitely-not-installed-xyz", required=False),),
        handler=lambda ctx: None,
    )
    runnable, notes = scenario.check_dependencies()
    assert runnable is True
    assert any("will degrade" in note for note in notes)


def test_a_dependency_check_that_raises_is_treated_as_unavailable():
    def explode() -> tuple[bool, str]:
        raise RuntimeError("the check broke")

    scenario = DemoScenario(
        name="broken-check", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        dependencies=(Dependency(name="thing", check=explode),),
        handler=lambda ctx: None,
    )
    runnable, notes = scenario.check_dependencies()
    assert runnable is False
    assert any("the check itself failed" in note for note in notes)


def test_a_missing_dependency_is_reported_before_execution(tmp_path):
    """Halfway through a demonstration is the worst time to find out."""
    ran = []
    scenario = DemoScenario(
        name="never-runs", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        dependencies=(binary_dependency("definitely-not-installed-xyz"),),
        handler=lambda ctx: ran.append(True),
    )
    with pytest.raises(DemoRunError, match="cannot run"):
        run_demo(
            scenario, operational_dsn=OPERATIONAL,
            mode_state=ModeState(), workdir=tmp_path,
        )
    assert ran == [], "the handler must not have been reached"


# ── Running ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", [
    "benign-activity", "degraded-evidence", "forensic-investigation",
])
def test_fast_scenarios_run(name, registry, tmp_path):
    """Acceptance criterion: `demo <name>` executes the selected scenario."""
    outcome = run_demo(
        registry.resolve(name), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path / name,
    )
    assert outcome.succeeded is True, outcome.failure
    assert outcome.scenario == name


def test_the_benign_control_contains_nothing(registry, tmp_path):
    """The result that matters for false alarms."""
    outcome = run_demo(
        registry.resolve("benign-activity"), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path,
    )
    assert outcome.verdict != "escalate"
    assert outcome.actions_executed == []


def test_the_degraded_scenario_demonstrates_the_fail_safe(registry, tmp_path):
    outcome = run_demo(
        registry.resolve("degraded-evidence"), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path,
    )
    assert outcome.verdict == "insufficient_evidence"
    assert outcome.actions_executed == []


def test_an_attack_scenario_contains_and_rolls_back(registry, tmp_path):
    outcome = run_demo(
        registry.resolve("multi-stage-attack"), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path,
    )
    assert outcome.verdict == "escalate"
    assert outcome.actions_executed, "an attack demo should contain something"
    assert set(outcome.actions_rolled_back) == set(outcome.actions_executed)
    assert outcome.audit_chain_ok is True


def test_the_audit_chain_is_not_applicable_when_nothing_was_decided(registry, tmp_path):
    """None, not False -- there was no chain to verify, which is different."""
    outcome = run_demo(
        registry.resolve("degraded-evidence"), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path,
    )
    assert outcome.audit_records == 0
    assert outcome.audit_chain_ok is None


# ── Mode handling around a run ──────────────────────────────────────────────


def test_a_run_enters_and_leaves_demo_mode(registry, tmp_path):
    """Rule 10: no silent mode change, and no session left in demo mode."""
    state = ModeState()
    assert state.mode is OperatingMode.NORMAL
    run_demo(
        registry.resolve("degraded-evidence"), operational_dsn=OPERATIONAL,
        mode_state=state, workdir=tmp_path,
    )
    assert state.mode is OperatingMode.NORMAL, "the session must be handed back"
    assert any("entered demo mode" in entry for entry in state.history)
    assert any("returned to normal" in entry for entry in state.history)


def test_a_failing_run_still_returns_to_normal_mode(tmp_path):
    def explode(ctx):
        raise RuntimeError("the demo broke")

    scenario = DemoScenario(
        name="explodes", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        handler=explode,
    )
    state = ModeState()
    outcome = run_demo(
        scenario, operational_dsn=OPERATIONAL, mode_state=state, workdir=tmp_path
    )
    assert outcome.succeeded is False
    assert "the demo broke" in outcome.failure
    assert state.mode is OperatingMode.NORMAL


def test_cleanup_runs_even_when_the_handler_fails(tmp_path):
    cleaned = []

    scenario = DemoScenario(
        name="cleans-up", description="d", category=DemoCategory.BENIGN,
        expected_severity="low", provenance=DataProvenance.SYNTHETIC,
        handler=lambda ctx: (_ for _ in ()).throw(RuntimeError("boom")),
        cleanup=lambda ctx: cleaned.append(True),
    )
    run_demo(scenario, operational_dsn=OPERATIONAL, mode_state=ModeState(), workdir=tmp_path)
    assert cleaned == [True]


# ── Isolation in practice ───────────────────────────────────────────────────


def test_a_run_writes_nowhere_near_the_operational_database(registry, tmp_path):
    """Acceptance criterion: demo data cannot contaminate operational data."""
    operational = f"sqlite:///{tmp_path / 'operational.db'}"

    from src.wazuh.storage import AlertStore

    real = AlertStore(dsn=operational)
    assert real.count() == 0

    run_demo(
        registry.resolve("benign-activity"), operational_dsn=operational,
        mode_state=ModeState(), workdir=tmp_path / "work",
    )

    assert AlertStore(dsn=operational).count() == 0, (
        "the operational database must be untouched"
    )
    assert (tmp_path / "operational-demo.db").exists(), "the demo wrote to its own database"


def test_demo_alerts_carry_the_demo_source_prefix(registry, tmp_path):
    """The second line of defence, if one ever escapes its database."""
    operational = f"sqlite:///{tmp_path / 'operational.db'}"
    run_demo(
        registry.resolve("benign-activity"), operational_dsn=operational,
        mode_state=ModeState(), workdir=tmp_path / "work",
    )

    from src.wazuh.storage import AlertStore

    demo_store = AlertStore(dsn=f"sqlite:///{tmp_path / 'operational-demo.db'}")
    alerts = demo_store.page(limit=20).alerts
    assert alerts
    assert all(is_demo_record(alert) for alert in alerts)
    assert all(alert.source.startswith("demo:") for alert in alerts)


def test_a_run_against_an_unisolatable_database_is_refused(registry, tmp_path):
    from src.demo.mode import DemoIsolationError

    with pytest.raises((DemoRunError, DemoIsolationError)):
        run_demo(
            registry.resolve("degraded-evidence"),
            operational_dsn="mysql://u:p@host/heimdall",
            mode_state=ModeState(), workdir=tmp_path,
        )


# ── Reproducibility ─────────────────────────────────────────────────────────


def test_the_same_seed_produces_the_same_result(registry, tmp_path):
    """A demo that changes between rehearsal and performance is not a demo."""
    scenario = registry.resolve("multi-stage-attack")
    first = run_demo(
        scenario, operational_dsn=f"sqlite:///{tmp_path / 'a.db'}",
        mode_state=ModeState(), workdir=tmp_path / "a", seed=11,
    )
    second = run_demo(
        scenario, operational_dsn=f"sqlite:///{tmp_path / 'b.db'}",
        mode_state=ModeState(), workdir=tmp_path / "b", seed=11,
    )
    assert first.alerts_ingested == second.alerts_ingested
    assert first.verdict == second.verdict
    assert first.actions_executed == second.actions_executed


def test_the_outcome_is_written_for_traceability(registry, tmp_path):
    outcome = run_demo(
        registry.resolve("degraded-evidence"), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path / "work",
        results_dir=tmp_path / "results",
    )
    assert outcome.results_file
    payload = json.loads(Path(outcome.results_file).read_text())
    assert payload["scenario"] == "degraded-evidence"
    assert payload["synthetic"] is True
    assert "not a measurement of production behaviour" in payload["note"]


def test_the_outcome_serialises(registry, tmp_path):
    outcome = run_demo(
        registry.resolve("degraded-evidence"), operational_dsn=OPERATIONAL,
        mode_state=ModeState(), workdir=tmp_path,
    )
    payload = outcome.to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["provenance"] == "synthetic"
    assert payload["provenance_caution"]
