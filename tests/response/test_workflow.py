"""Severity-driven blue-team workflow (issue #160, QoL#9).

Two acceptance criteria shape these tests, and they pull in opposite
directions: high and critical alerts must trigger the enhanced workflow, and
medium and low must **not** create response noise. Running the full machinery on
everything is how a SOC ends up ignoring the tool, so the tests at the bottom
tiers assert absence as carefully as the top ones assert presence.

The other theme is that nothing outside the playbook executes, and the
disruptive verbs always need a human whatever the execution mode says.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.models.alert import Alert, Severity
from src.models.response_action import ActionType, RiskTier
from src.response.playbook import (
    NEVER_AUTOMATIC,
    PLAYBOOK,
    ExecutionMode,
    executable_actions,
    is_executable,
    lookup_action,
    validate_target,
)
from src.response.workflow import (
    TIER_POLICIES,
    ExecutionStatus,
    ResponseRecommendation,
    WorkflowTier,
    plan_response,
    policy_for,
    tier_for,
)

WHEN = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
ALL_EVIDENCE = {
    "raw_log", "rule", "entities", "attack_mapping",
    "detector_output", "reasoned_verdict", "forensics", "enrichment",
}


def alert_at(severity: Severity, **overrides) -> Alert:
    fields = dict(
        id=f"alert-{severity.value}", ts=WHEN, severity=severity, severity_raw=12,
        rule_id="5503", rule_description="authentication failures",
        agent_id="003", agent_name="web-01", source_ip="198.51.100.7", user="alice",
        mitre_techniques=["T1110"], raw_log="sshd: failed password",
    )
    fields.update(overrides)
    return Alert(**fields)


# ── Tiering ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("severity,tier", [
    (Severity.CRITICAL, WorkflowTier.CRITICAL),
    (Severity.HIGH, WorkflowTier.HIGH),
    (Severity.MEDIUM, WorkflowTier.MEDIUM),
    (Severity.LOW, WorkflowTier.LOW),
    (Severity.INFO, WorkflowTier.LOW),
])
def test_severity_maps_to_a_tier(severity, tier):
    assert tier_for(severity) is tier


def test_an_unknown_severity_falls_to_medium():
    """Not critical (floods the queue) and not low (hides it)."""
    assert tier_for("peculiar") is WorkflowTier.MEDIUM
    assert tier_for(None) is WorkflowTier.MEDIUM


def test_tiering_is_case_insensitive():
    assert tier_for("CRITICAL") is WorkflowTier.CRITICAL


def test_every_tier_has_a_policy():
    for tier in WorkflowTier:
        assert tier in TIER_POLICIES
        assert TIER_POLICIES[tier].description


def test_only_the_top_two_tiers_run_the_response_workflow():
    assert WorkflowTier.CRITICAL.runs_response_workflow is True
    assert WorkflowTier.HIGH.runs_response_workflow is True
    assert WorkflowTier.MEDIUM.runs_response_workflow is False
    assert WorkflowTier.LOW.runs_response_workflow is False


def test_the_policy_table_matches_the_issues_description():
    critical = policy_for(Severity.CRITICAL)
    assert critical.notify_prominently and critical.prioritise_investigation
    assert critical.collect_forensics and critical.propose_containment

    high = policy_for(Severity.HIGH)
    assert high.notify_prominently and high.propose_containment
    assert high.prioritise_investigation is False, "prioritisation is the critical tier's"

    medium = policy_for(Severity.MEDIUM)
    assert medium.notify and not medium.notify_prominently
    assert medium.mitigations_on_request_only is True
    assert medium.propose_containment is False

    low = policy_for(Severity.LOW)
    assert low.notify is False
    assert low.recommend_mitigations is False
    assert low.propose_containment is False


# ── The enhanced workflow fires at the top ──────────────────────────────────


@pytest.mark.parametrize("severity", [Severity.CRITICAL, Severity.HIGH])
def test_high_and_critical_produce_recommendations(severity):
    """Acceptance criterion: the enhanced workflow triggers."""
    plan = plan_response(
        alert=alert_at(severity), techniques=["T1110"], available_evidence=ALL_EVIDENCE
    )
    assert plan.recommendations, f"{severity.value} produced nothing"
    assert plan.policy.notify_prominently is True


def test_critical_collects_forensics_and_high_does_not():
    assert policy_for(Severity.CRITICAL).collect_forensics is True
    assert policy_for(Severity.HIGH).collect_forensics is False


def test_recommendations_carry_a_framework_reference():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
    )
    assert any("ATT&CK" in rec.framework_reference for rec in plan.recommendations)


def test_an_application_finding_carries_an_owasp_reference():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1190"],
        available_evidence=ALL_EVIDENCE,
    )
    assert any("OWASP" in rec.framework_reference for rec in plan.recommendations)


def test_every_recommendation_states_its_benefit_and_risk():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
    )
    for rec in plan.recommendations:
        assert rec.expected_benefit, f"{rec.suggested_action} has no stated benefit"
        assert rec.operational_risk, f"{rec.suggested_action} has no stated risk"
        assert rec.reversibility


def test_a_recommendation_records_its_evidence_references():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence={"entities", "rule"},
    )
    supported = [r for r in plan.recommendations if r.execution_status is ExecutionStatus.PROPOSED]
    assert supported
    assert all(rec.evidence_refs for rec in supported)


def test_missing_evidence_refuses_the_recommendation_with_a_reason():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"], available_evidence=set()
    )
    refused = [r for r in plan.recommendations if r.execution_status is ExecutionStatus.REFUSED]
    assert refused
    assert all("required evidence is absent" in r.refusal_reason for r in refused)


# ── No noise at the bottom ──────────────────────────────────────────────────


def test_low_severity_produces_no_recommendations_at_all():
    """Acceptance criterion: medium and low do not create response noise."""
    plan = plan_response(
        alert=alert_at(Severity.LOW), techniques=["T1110"], available_evidence=ALL_EVIDENCE
    )
    assert plan.recommendations == []
    assert plan.requires_operator is False
    assert any("recorded and monitored" in note for note in plan.notes)


def test_low_severity_does_not_notify():
    assert policy_for(Severity.LOW).notify is False


def test_low_severity_produces_nothing_even_on_request():
    """The bottom tier has no response workflow to ask for."""
    plan = plan_response(
        alert=alert_at(Severity.LOW), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE, on_request=True,
    )
    assert plan.recommendations == []


def test_medium_produces_nothing_unprompted():
    plan = plan_response(
        alert=alert_at(Severity.MEDIUM), techniques=["T1110"], available_evidence=ALL_EVIDENCE
    )
    assert plan.recommendations == []
    assert any("on request" in note for note in plan.notes)


def test_medium_produces_recommendations_when_asked():
    plan = plan_response(
        alert=alert_at(Severity.MEDIUM), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE, on_request=True,
    )
    assert plan.recommendations


def test_medium_never_proposes_containment_even_on_request():
    """Advice, yes. Taking a host off the network, no."""
    plan = plan_response(
        alert=alert_at(Severity.MEDIUM), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE, on_request=True,
        model_suggestions=[("Isolate the host", ActionType.ISOLATE_HOST, "web-01")],
    )
    assert plan.policy.propose_containment is False
    executable = [r for r in plan.recommendations if r.action is not None]
    assert executable
    assert all(r.execution_status is ExecutionStatus.REFUSED for r in executable)
    assert all("not proposed at medium severity" in r.refusal_reason for r in executable)


# ── The playbook is the only route to execution ─────────────────────────────


def test_the_playbook_covers_every_backend_action():
    assert set(executable_actions()) == set(ActionType)


def test_an_action_outside_the_playbook_is_refused():
    """The issue's rule 5. A model cannot talk the system into a new verb."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Terminate the process", "kill_process", "1234")],
        proposed_by="phi4-mini",
    )
    refused = [r for r in plan.recommendations if r.proposed_by]
    assert refused
    assert refused[0].execution_status is ExecutionStatus.REFUSED
    assert "not in the response playbook" in refused[0].refusal_reason
    assert refused[0].action is None


def test_is_executable_rejects_an_unknown_verb():
    assert is_executable("kill_process") is False
    assert is_executable(ActionType.ISOLATE_HOST) is True


def test_a_refused_action_is_recorded_not_dropped():
    """An operator should see that something was proposed and declined."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Do something odd", "format_disk", "sda")],
    )
    assert any(r.execution_status is ExecutionStatus.REFUSED for r in plan.recommendations)


# ── Disruptive verbs always need a human ────────────────────────────────────


@pytest.mark.parametrize("action", sorted(NEVER_AUTOMATIC, key=lambda a: a.value))
def test_the_disruptive_verbs_always_require_approval(action):
    """Rule 7: these are never executed automatically."""
    entry = lookup_action(action)
    assert entry is not None
    assert entry.requires_approval is True


@pytest.mark.parametrize("action", sorted(NEVER_AUTOMATIC, key=lambda a: a.value))
def test_policy_mode_cannot_auto_run_a_disruptive_verb(action):
    """ExecutionMode.POLICY widens what policy may run, not this."""
    target = {"block_ip": "198.51.100.7", "isolate_host": "web-01",
              "disable_account": "alice"}[action.value]
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("do it", action, target)],
        mode=ExecutionMode.POLICY,
    )
    proposed = [r for r in plan.recommendations if r.proposed_by][0]
    assert proposed.approval_required is True
    assert proposed.execution_status is ExecutionStatus.AWAITING_APPROVAL


def test_a_rollback_verb_may_run_under_policy():
    """A rollback restores service rather than withdrawing it."""
    entry = lookup_action(ActionType.RESTORE_HOST)
    assert entry.requires_approval is False
    assert entry.risk_tier is RiskTier.LOW


def test_every_playbook_entry_states_its_effect_and_risk():
    for entry in PLAYBOOK:
        assert entry.expected_effect
        assert entry.operational_risk
        assert len(entry.operational_risk) > 15


def test_every_disruptive_entry_is_reversible_with_a_named_counter_action():
    for entry in PLAYBOOK:
        if entry.action in NEVER_AUTOMATIC:
            assert entry.reversible is True
            assert entry.reverses_with is not None


def test_playbook_ids_are_unique():
    ids = [entry.id for entry in PLAYBOOK]
    assert len(ids) == len(set(ids))


# ── Parameter validation ────────────────────────────────────────────────────


@pytest.mark.parametrize("action,target,valid", [
    (ActionType.BLOCK_IP, "198.51.100.7", True),
    (ActionType.BLOCK_IP, "not-an-ip", False),
    (ActionType.BLOCK_IP, "", False),
    (ActionType.ISOLATE_HOST, "web-01", True),
    (ActionType.ISOLATE_HOST, "web 01", False),
    (ActionType.ISOLATE_HOST, "../etc/passwd", False),
    (ActionType.DISABLE_ACCOUNT, "alice", True),
    (ActionType.DISABLE_ACCOUNT, "CORP\\alice", True),
    (ActionType.DISABLE_ACCOUNT, "alice smith", False),
])
def test_target_validation(action, target, valid):
    """Rule 6: validate required parameters before preparing anything."""
    result = validate_target(lookup_action(action), target)
    assert result.valid is valid
    if not valid:
        assert result.problems


def test_a_malformed_target_refuses_before_preparation():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Block it", ActionType.BLOCK_IP, "not-an-ip")],
    )
    proposed = [r for r in plan.recommendations if r.proposed_by][0]
    assert proposed.execution_status is ExecutionStatus.REFUSED
    assert "not a valid IP address" in proposed.refusal_reason


# ── Pseudo-automation and dry run ───────────────────────────────────────────


def test_dry_run_prepares_but_does_not_execute():
    """Rule 10: a dry-run mode for all response actions."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
        mode=ExecutionMode.DRY_RUN,
    )
    proposed = [r for r in plan.recommendations if r.proposed_by][0]
    assert proposed.execution_status is ExecutionStatus.DRY_RUN


def test_dry_run_still_shows_the_effect_and_the_risk():
    """The point of a dry run is seeing what would happen."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
        mode=ExecutionMode.DRY_RUN,
    )
    proposed = [r for r in plan.recommendations if r.proposed_by][0]
    assert "loses network connectivity" in proposed.expected_benefit
    assert proposed.operational_risk


def test_dry_run_still_validates_the_target():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Block", ActionType.BLOCK_IP, "nonsense")],
        mode=ExecutionMode.DRY_RUN,
    )
    proposed = [r for r in plan.recommendations if r.proposed_by][0]
    assert proposed.execution_status is ExecutionStatus.REFUSED


def test_approval_required_is_the_default_mode():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
    )
    assert plan.mode is ExecutionMode.APPROVAL_REQUIRED
    assert plan.requires_operator is True


def test_nothing_in_a_plan_has_executed():
    """A plan describes; it does not act. Statuses prove it."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
    )
    assert all(
        rec.execution_status is not ExecutionStatus.EXECUTED for rec in plan.recommendations
    )


# ── Provenance ──────────────────────────────────────────────────────────────


def test_a_model_proposal_names_the_model():
    """Rule 9: record which model proposed it."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
        proposed_by="phi4-mini",
    )
    assert [r for r in plan.recommendations if r.proposed_by][0].proposed_by == "phi4-mini"


def test_an_unnamed_model_is_recorded_as_unnamed_not_blank():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
    )
    assert [r for r in plan.recommendations if r.action][0].proposed_by == "unnamed model"


def test_a_knowledge_base_recommendation_names_no_model():
    """The honest distinction between curated advice and a model's idea."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
    )
    assert all(rec.proposed_by == "" for rec in plan.recommendations)


def test_a_rejected_model_suggestion_is_noted_on_the_plan():
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("rm -rf /var/log", ActionType.BLOCK_IP, "198.51.100.7")],
    )
    assert any("rejected" in note for note in plan.notes)


# ── Serialisation ───────────────────────────────────────────────────────────


def test_the_plan_serialises_with_every_required_field():
    """The issue's rule 3 lists eleven fields; all must survive."""
    plan = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
        model_suggestions=[("Isolate", ActionType.ISOLATE_HOST, "web-01")],
        proposed_by="phi4-mini",
    )
    payload = plan.to_dict()
    json.loads(json.dumps(payload, default=str))

    recommendation = payload["recommendations"][0]
    for field_name in (
        "alert_id", "severity", "finding", "evidence_refs", "suggested_action",
        "framework_reference", "expected_benefit", "operational_risk",
        "reversibility", "approval_required", "execution_status",
    ):
        assert field_name in recommendation, f"missing {field_name}"


def test_the_plan_records_the_tier_and_its_policy():
    payload = plan_response(
        alert=alert_at(Severity.CRITICAL), techniques=["T1110"],
        available_evidence=ALL_EVIDENCE,
    ).to_dict()
    assert payload["tier"] == "critical"
    assert payload["policy"]["collect_forensics"] is True


def test_a_recommendation_serialises_on_its_own():
    payload = ResponseRecommendation(
        alert_id="a", severity="high", finding="f", suggested_action="do something"
    ).to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["execution_status"] == "proposed"
    assert payload["executable"] is False, "no action verb means nothing to execute"


# ── CLI integration ─────────────────────────────────────────────────────────


def _run_respond(alert, args, investigations=None):
    """Drive `respond` against a real store, capturing what it printed."""
    from rich.console import Console

    from agent.repl_commands import cmd_respond
    from src.cli.commands import CommandContext

    class Store:
        def get(self, alert_id):
            class Record:
                payload = alert.model_dump(mode="json")

            return Record() if alert_id == alert.id else None

    console = Console(record=True, width=160)
    context = CommandContext(
        console=console, settings=object(), alert_store=Store(),
        investigations=investigations or {},
    )
    cmd_respond(context, [alert.id, *args])
    return console.export_text()


def test_respond_shows_recommendations_for_a_critical_alert():
    """Acceptance criterion: recommendations are integrated into the CLI."""
    text = _run_respond(alert_at(Severity.CRITICAL), [])
    assert "CRITICAL" in text
    assert "Response recommendations" in text
    assert "ATT&CK" in text


def test_respond_states_that_nothing_has_run():
    text = _run_respond(alert_at(Severity.CRITICAL), [])
    assert "Nothing above has run" in text


def test_respond_shows_who_must_approve():
    text = _run_respond(alert_at(Severity.CRITICAL), [])
    assert "human" in text


def test_respond_produces_nothing_for_a_low_severity_alert():
    text = _run_respond(alert_at(Severity.LOW), [])
    assert "recorded and monitored" in text
    assert "Response recommendations" not in text


def test_respond_tells_you_how_to_ask_at_medium_severity():
    text = _run_respond(alert_at(Severity.MEDIUM), [])
    assert "--recommend" in text


def test_respond_generates_recommendations_at_medium_when_asked():
    text = _run_respond(alert_at(Severity.MEDIUM), ["--recommend"])
    assert "Response recommendations" in text


def test_respond_always_prints_next_steps():
    """Acceptance criterion: the output always says what to do next."""
    for severity in (Severity.CRITICAL, Severity.MEDIUM, Severity.LOW):
        text = _run_respond(alert_at(severity), [])
        assert "What to do next" in text, f"{severity.value} had no next steps"


def test_respond_refuses_an_unknown_alert():
    """A bad id gets a usable message, not a traceback."""
    from rich.console import Console

    from agent.repl_commands import cmd_respond
    from src.cli.commands import CommandContext, CommandError

    class EmptyStore:
        def get(self, alert_id):
            return None

    context = CommandContext(
        console=Console(record=True), settings=object(),
        alert_store=EmptyStore(), investigations={},
    )
    with pytest.raises(CommandError, match="No alert with id"):
        cmd_respond(context, ["alert-does-not-exist"])


def test_respond_uses_a_stored_investigations_evidence():
    """More evidence present should mean fewer refusals for missing evidence."""
    alert = alert_at(Severity.CRITICAL)
    without = _run_respond(alert, [])
    with_stored = _run_respond(
        alert, [],
        investigations={
            alert.id: {
                "detection": {"predicted_class": "brute_force", "confidence": 0.9},
                "decision": {"verdict": "escalate", "confidence": 0.9},
                "forensics": {"findings": ["something"]},
                "enrichment": {"verdict": "malicious"},
            }
        },
    )
    assert without.count("required evidence is absent") >= with_stored.count(
        "required evidence is absent"
    )
