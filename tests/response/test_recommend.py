"""Verdict -> recommended containment (issue #116, TG#1).

The mapping's job is to propose the right containment for the right reason,
and to route anything uncertain to a human rather than acting on it quietly.
"""

from __future__ import annotations

import pytest

from src.models.response_action import ActionType, RiskTier
from src.models.triage_result import TriageVerdict
from src.response.recommend import LOW_CONFIDENCE_THRESHOLD, recommend_actions


class FakeDecision:
    """Stands in for TriageDecision without pulling in the whole policy."""

    def __init__(self, verdict=TriageVerdict.ESCALATE, confidence=0.95, needs_review=False):
        self.final_verdict = verdict
        self.confidence = confidence
        self.needs_review = needs_review


def alert(**overrides):
    base = {
        "id": "a1",
        "severity": "high",
        "rule_description": "sshd: brute force",
        "source_ip": "45.33.32.156",
        "agent_name": "web-01",
        "user": "jdoe",
        "mitre_tactics": [],
        "mitre_techniques": [],
    }
    base.update(overrides)
    return base


def actions_of(recommendations):
    return [r.action for r in recommendations]


# --------------------------------------------------------------------------- #
# Only escalation proposes containment                                         #
# --------------------------------------------------------------------------- #


class TestVerdictGate:
    @pytest.mark.parametrize(
        "verdict",
        [TriageVerdict.BENIGN, TriageVerdict.MONITOR, TriageVerdict.INSUFFICIENT_DATA],
    )
    def test_nothing_is_proposed_below_escalate(self, verdict):
        """A system that contains what it is merely monitoring gets switched off."""
        assert recommend_actions(alert(), FakeDecision(verdict=verdict)) == []

    def test_escalation_proposes_containment(self):
        assert recommend_actions(alert(), FakeDecision()) != []


# --------------------------------------------------------------------------- #
# Target selection                                                             #
# --------------------------------------------------------------------------- #


class TestTargetSelection:
    def test_the_source_address_is_proposed_for_blocking(self):
        recs = recommend_actions(alert(), FakeDecision())
        block = next(r for r in recs if r.action is ActionType.BLOCK_IP)
        assert block.target == "45.33.32.156"

    def test_targets_come_from_alert_fields_not_model_prose(self):
        """A prompt-injected address has no structured field to arrive in."""
        recs = recommend_actions(alert(source_ip=None, agent_name=None, user=None), FakeDecision())
        assert recs == []

    def test_a_post_compromise_tactic_proposes_host_isolation(self):
        """Blocking an IP does not contain an attacker already on the host."""
        recs = recommend_actions(
            alert(mitre_tactics=["TA0008"]), FakeDecision()  # Lateral Movement
        )
        assert ActionType.ISOLATE_HOST in actions_of(recs)

    def test_critical_severity_alone_proposes_host_isolation(self):
        recs = recommend_actions(alert(severity="critical"), FakeDecision())
        assert ActionType.ISOLATE_HOST in actions_of(recs)

    def test_an_early_stage_alert_does_not_isolate_the_host(self):
        """Reconnaissance from outside does not warrant taking a host down."""
        recs = recommend_actions(
            alert(severity="high", mitre_tactics=["TA0043"]), FakeDecision()
        )
        assert ActionType.ISOLATE_HOST not in actions_of(recs)

    def test_credential_tactics_propose_disabling_the_account(self):
        """A stolen credential is not contained by blocking one address."""
        recs = recommend_actions(
            alert(mitre_tactics=["TA0006"]), FakeDecision()  # Credential Access
        )
        assert ActionType.DISABLE_ACCOUNT in actions_of(recs)

    def test_no_account_action_without_a_credential_tactic(self):
        recs = recommend_actions(alert(mitre_tactics=["TA0008"]), FakeDecision())
        assert ActionType.DISABLE_ACCOUNT not in actions_of(recs)

    def test_a_full_chain_proposes_all_three(self):
        recs = recommend_actions(
            alert(mitre_tactics=["TA0006", "TA0008"], severity="critical"), FakeDecision()
        )
        assert set(actions_of(recs)) == {
            ActionType.BLOCK_IP,
            ActionType.ISOLATE_HOST,
            ActionType.DISABLE_ACCOUNT,
        }


# --------------------------------------------------------------------------- #
# Approval routing                                                             #
# --------------------------------------------------------------------------- #


class TestApprovalRouting:
    def test_high_tier_actions_always_require_approval(self):
        recs = recommend_actions(alert(mitre_tactics=["TA0008"]), FakeDecision())
        isolate = next(r for r in recs if r.action is ActionType.ISOLATE_HOST)
        assert isolate.risk_tier is RiskTier.HIGH
        assert isolate.requires_approval

    def test_a_confident_low_tier_action_does_not_require_approval(self):
        recs = recommend_actions(alert(), FakeDecision(confidence=0.95))
        block = next(r for r in recs if r.action is ActionType.BLOCK_IP)
        assert block.risk_tier is RiskTier.LOW
        assert not block.requires_approval

    def test_low_confidence_escalates_a_low_tier_action_to_a_human(self):
        recs = recommend_actions(
            alert(), FakeDecision(confidence=LOW_CONFIDENCE_THRESHOLD - 0.1)
        )
        block = next(r for r in recs if r.action is ActionType.BLOCK_IP)
        assert block.requires_approval
        assert any("confidence" in reason for reason in block.approval_reasons)

    def test_a_guard_flagged_verdict_requires_approval(self):
        recs = recommend_actions(alert(), FakeDecision(), guard_flagged=True)
        block = next(r for r in recs if r.action is ActionType.BLOCK_IP)
        assert block.requires_approval
        assert any("guard" in reason for reason in block.approval_reasons)

    def test_needs_review_requires_approval(self):
        recs = recommend_actions(alert(), FakeDecision(needs_review=True))
        assert all(r.requires_approval for r in recs)

    def test_doubt_asks_rather_than_suppressing_the_action(self):
        """Failing safe means routing to a human, not doing nothing about an intrusion."""
        recs = recommend_actions(alert(), FakeDecision(confidence=0.1, needs_review=True))
        assert recs, "an uncertain escalation must still propose containment"
        assert all(r.requires_approval for r in recs)

    def test_a_high_tier_recommendation_cannot_be_built_without_approval(self):
        """The model itself enforces it, so no caller can construct an exception."""
        from src.models.response_action import RecommendedAction

        rec = RecommendedAction(
            action=ActionType.ISOLATE_HOST,
            target="web-01",
            risk_tier=RiskTier.HIGH,
            rationale="test",
            requires_approval=False,  # ignored
        )
        assert rec.requires_approval


# --------------------------------------------------------------------------- #
# Evidence carried with the proposal                                           #
# --------------------------------------------------------------------------- #


class TestRationale:
    def test_every_recommendation_states_why(self):
        recs = recommend_actions(
            alert(mitre_tactics=["TA0006", "TA0008"], severity="critical"), FakeDecision()
        )
        assert all(r.rationale for r in recs)

    def test_technique_ids_travel_with_the_recommendation(self):
        recs = recommend_actions(
            alert(mitre_tactics=["TA0008"], mitre_techniques=["T1021.001"]), FakeDecision()
        )
        assert all("T1021.001" in r.mitre_refs for r in recs)

    def test_the_isolation_rationale_names_the_tactic_that_justified_it(self):
        recs = recommend_actions(alert(mitre_tactics=["TA0008"]), FakeDecision())
        isolate = next(r for r in recs if r.action is ActionType.ISOLATE_HOST)
        assert "TA0008" in isolate.rationale


# --------------------------------------------------------------------------- #
# Integration with the real decision policy                                    #
# --------------------------------------------------------------------------- #


class TestRealTriageDecision:
    """The mapping reads a real TriageDecision, not only the test double above.

    `recommend_actions` accesses `final_verdict`, `confidence` and
    `needs_review` structurally, so a rename in the decision policy would
    silently stop producing recommendations. This fails instead.
    """

    def _decision(self, **kw):
        from src.reasoning.decision_policy import TriageDecision

        from src.models.triage_result import TriageVerdict

        params = {"final_verdict": TriageVerdict.ESCALATE, "confidence": 0.9}
        params.update(kw)
        return TriageDecision(**params)

    def test_a_real_escalation_produces_the_full_action_set(self):
        recs = recommend_actions(
            alert(mitre_tactics=["TA0006", "TA0008"], severity="critical"), self._decision()
        )
        assert set(actions_of(recs)) == {
            ActionType.BLOCK_IP,
            ActionType.ISOLATE_HOST,
            ActionType.DISABLE_ACCOUNT,
        }

    def test_a_real_benign_verdict_proposes_nothing(self):
        from src.models.triage_result import TriageVerdict

        assert recommend_actions(alert(), self._decision(final_verdict=TriageVerdict.BENIGN)) == []

    def test_the_policy_needs_review_flag_routes_to_a_human(self):
        recs = recommend_actions(alert(), self._decision(needs_review=True))
        assert recs and all(r.requires_approval for r in recs)

    def test_an_insufficient_data_decision_proposes_nothing(self):
        """The fail-safe verdict must not trigger containment."""
        from src.models.triage_result import TriageVerdict

        decision = self._decision(final_verdict=TriageVerdict.INSUFFICIENT_DATA, confidence=0.0)
        assert recommend_actions(alert(), decision) == []
