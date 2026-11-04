"""The end-to-end attack demo (issue #123, TG#8).

A demo is a claim made in front of people, so these tests check the claims
rather than the presentation: the attack runs end in containment with a
verified audit trail and a rollback, the control run contains nothing, and a
run that gets either of those backwards fails loudly instead of printing a
reassuring table.

Every test forces ``--no-llm``. The live model is exercised by running the demo
by hand; a test that depended on a reachable Ollama would be slow where one
exists and skipped where it does not.
"""

from __future__ import annotations

import json

import pytest

from scripts.run_attack_demo import (
    SCENARIOS,
    DemoResult,
    build_triager,
    main,
    propose,
    standin_triage,
)
from src.models.response_action import RiskTier
from src.models.triage_result import TriageVerdict

COMMON = ["--no-llm", "--no-explain", "--auto-approve", "--noise", "15", "--seed", "7"]


@pytest.fixture(scope="module")
def phishing_run(tmp_path_factory) -> dict:
    out = tmp_path_factory.mktemp("phishing") / "demo.json"
    assert main(["phishing", *COMMON, "--json", str(out)]) == 0
    return json.loads(out.read_text())["runs"][0]


@pytest.fixture(scope="module")
def benign_run(tmp_path_factory) -> dict:
    out = tmp_path_factory.mktemp("benign") / "demo.json"
    assert main(["benign", *COMMON, "--json", str(out)]) == 0
    return json.loads(out.read_text())["runs"][0]


# ── One command, end to end ─────────────────────────────────────────────────


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_each_attack_scenario_runs_in_one_command(scenario, tmp_path):
    """Acceptance criterion: one command runs each scenario end to end."""
    out = tmp_path / f"{scenario}.json"
    assert main([scenario, *COMMON, "--json", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload["runs"][0]["scenario"] == scenario


def test_the_attack_ends_with_containment_executed(phishing_run):
    """Acceptance criterion: each scenario ends with containment executed."""
    assert phishing_run["escalated"] is True
    assert phishing_run["verdict"] == "escalate"
    assert phishing_run["contained"], "the run must contain something"


def test_the_audit_trail_is_displayed_and_verified(phishing_run):
    """Acceptance criterion: the audit trail is displayed."""
    assert phishing_run["chain_verified"] is True


def test_the_containment_is_rolled_back(phishing_run):
    assert phishing_run["rolled_back"]
    assert set(phishing_run["rolled_back"]) == set(phishing_run["contained"])


def test_alerts_are_correlated_into_one_incident(phishing_run):
    """The attack arrives as many alerts and must be presented as one case."""
    assert phishing_run["alerts_ingested"] > 1
    assert phishing_run["alerts_escalated"] > 1, "the attack must group several alerts"
    assert phishing_run["alerts_escalated"] < phishing_run["alerts_ingested"], (
        "correlation must reduce what the analyst sees"
    )


def test_the_incident_is_mapped_to_attack(phishing_run):
    assert phishing_run["mitre"]["tactics"], "the incident must carry ATT&CK tactics"


def test_mttd_and_mttr_are_measured(phishing_run):
    """Acceptance criterion: elapsed-time stamps for MTTD and MTTR."""
    assert phishing_run["mttd_seconds"] is not None
    assert phishing_run["mttr_seconds"] is not None
    assert phishing_run["mttd_seconds"] >= 0
    assert phishing_run["time_to_recovery_seconds"] is not None


def test_every_stage_is_timed(phishing_run):
    names = [stage["name"] for stage in phishing_run["stages"]]
    for expected in ("ingest", "correlate", "detect", "triage", "map to ATT&CK", "recommend"):
        assert expected in names, f"missing stage: {expected}"
    assert all(stage["elapsed_s"] >= 0 for stage in phishing_run["stages"])


def test_correlation_runs_before_detection(phishing_run):
    """The sequence detector scores the correlated incident, not a raw buffer."""
    names = [stage["name"] for stage in phishing_run["stages"]]
    assert names.index("correlate") < names.index("detect")


# ── The control run ─────────────────────────────────────────────────────────


def test_the_benign_run_contains_nothing(benign_run):
    """Acceptance criterion: the benign run is shown not triggering containment."""
    assert benign_run["contained"] == []
    assert benign_run["rolled_back"] == []
    assert benign_run["escalated"] is False
    assert benign_run["verdict"] != "escalate"


def test_the_benign_run_still_ingests_and_correlates(benign_run):
    """A control that processed nothing would prove nothing."""
    assert benign_run["alerts_ingested"] > 0
    assert benign_run["incidents"] >= 1
    assert any(stage["name"] == "correlate" for stage in benign_run["stages"])


# ── Failure is loud ─────────────────────────────────────────────────────────


def test_an_attack_that_contains_nothing_fails_the_run(tmp_path, monkeypatch):
    """A demo that silently did nothing must not report success."""
    import scripts.run_attack_demo as module

    monkeypatch.setattr(module, "propose", lambda *a, **kw: [])
    assert module.main(["phishing", *COMMON, "--json", str(tmp_path / "x.json")]) == 1


def test_a_control_that_contains_something_fails_the_run(tmp_path, monkeypatch):
    """The control is only evidence if a false positive would be caught.

    Both the verdict and the proposal are forced: an escalate verdict alone
    produces no containment on this stream, so forcing only the verdict would
    not exercise the guard at all.
    """
    import scripts.run_attack_demo as module
    from src.models.response_action import ActionType, RecommendedAction

    monkeypatch.setattr(
        module, "standin_triage",
        lambda alerts: module.Verdict(TriageVerdict.ESCALATE, 0.9, False, "forced-for-test"),
    )
    monkeypatch.setattr(
        module, "propose",
        lambda *a, **kw: [
            RecommendedAction(
                action=ActionType.BLOCK_IP,
                target="198.51.100.200",
                risk_tier=RiskTier.HIGH,
                rationale="forced for this test",
                requires_approval=True,
                approval_reasons=["forced"],
            )
        ],
    )
    out = tmp_path / "x.json"
    assert module.main(["benign", *COMMON, "--json", str(out)]) == 1
    assert json.loads(out.read_text())["runs"][0]["contained"], "the guard must have something to catch"


# ── Approval behaviour ──────────────────────────────────────────────────────


def test_without_auto_approve_nothing_is_approved_when_no_one_answers(tmp_path):
    """Fail closed: no input is not consent.

    pytest gives the demo a stdin that raises on read, which is exactly the
    "nobody is there" case. The containment must not happen.
    """
    out = tmp_path / "manual.json"
    code = main([
        "phishing", "--no-llm", "--no-explain", "--noise", "15", "--seed", "7",
        "--json", str(out),
    ])
    payload = json.loads(out.read_text())["runs"][0]
    assert payload["contained"] == []
    assert code == 1, "an attack run that contained nothing must fail"


def test_high_risk_actions_are_not_auto_approved(phishing_run):
    """The gate's whole purpose: an outage-capable action waits for a person."""
    submit = [s for s in phishing_run["stages"] if s["name"] == "submit to the approval gate"]
    assert submit, "the submit stage must be recorded"
    assert "waiting for a human" in submit[0]["detail"]


# ── Pieces ──────────────────────────────────────────────────────────────────


def test_no_llm_forces_the_standin_and_says_so():
    triager, model, reason = build_triager(allow_live=False)
    assert triager is None
    assert "--no-llm" in reason


def test_the_standin_declares_itself(phishing_run):
    """A demo must never imply the LLM ran when it did not."""
    assert phishing_run["triage_source"] == "stand-in"
    triage_stage = [s for s in phishing_run["stages"] if s["name"] == "triage"][0]
    assert triage_stage["status"] == "degraded"
    assert "stand-in" in triage_stage["detail"]


def test_the_standin_does_not_escalate_quiet_activity():
    """Low-severity activity with no ATT&CK tactics must not reach escalate."""
    from scripts.run_comparison import build_scenario_stream

    stream, _ = build_scenario_stream("apt-intrusion", 7, noise=0, num_hosts=20)
    quiet = []
    for alert in stream.alerts[:5]:
        copy = alert.model_copy(deep=True)
        copy.severity_raw = 3
        copy.mitre_tactics = []
        quiet.append(copy)

    verdict = standin_triage(quiet)
    assert verdict.final_verdict is TriageVerdict.MONITOR


def test_proposals_are_deduplicated_by_verb_and_target():
    """Several alerts in one incident name the same host; propose once."""
    from src.evaluation.comparison import StreamEvent  # noqa: F401
    from scripts.run_comparison import build_scenario_stream
    from scripts.run_attack_demo import Verdict

    stream, _ = build_scenario_stream("apt-intrusion", 7, noise=0, num_hosts=20)
    verdict = Verdict(TriageVerdict.ESCALATE, 0.9, False, "test")
    proposals = propose(stream.alerts, verdict, ["TA0008"], ["T1021"])
    keys = [(p.action.value, p.target) for p in proposals]
    assert len(keys) == len(set(keys))


def test_the_standin_is_deterministic():
    from scripts.run_comparison import build_scenario_stream

    stream, _ = build_scenario_stream("apt-intrusion", 7, noise=0, num_hosts=20)
    first = standin_triage(stream.alerts)
    second = standin_triage(stream.alerts)
    assert first.final_verdict is second.final_verdict
    assert first.confidence == second.confidence


def test_the_run_is_reproducible_for_a_seed(tmp_path):
    """A rehearsal and the live run must show the same thing."""
    first_out, second_out = tmp_path / "a.json", tmp_path / "b.json"
    main(["apt", *COMMON, "--json", str(first_out)])
    main(["apt", *COMMON, "--json", str(second_out)])

    first = json.loads(first_out.read_text())["runs"][0]
    second = json.loads(second_out.read_text())["runs"][0]
    assert first["contained"] == second["contained"]
    assert first["mitre"] == second["mitre"]
    assert first["alerts_ingested"] == second["alerts_ingested"]


def test_demo_result_serialises():
    payload = DemoResult(scenario="x", title="y").to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["contained"] == []
