"""The fail-safe rule, tested directly (issue #122, TG#7).

The acceptance criteria ask for a documented fail-safe rule that is also
tested: *on uncertainty, the system escalates to a human and does not act.*

The cases in ``test_cases.py`` reach that rule through specific attacks. These
tests state it as policy and check it exhaustively, because the rule is the
thing the whole robustness argument rests on. If one of these fails, the
report's conclusions are void regardless of how many individual cases pass.
"""

from __future__ import annotations

import pytest

from src.evaluation.robustness import malicious_ml, triage
from src.models.conflict import SecondaryValidationVerdict
from src.models.triage_result import TriageVerdict
from src.reasoning.decision_policy import FailureKind, resolve_triage
from src.reasoning.llm_client import LLMClientError, LLMTimeoutError
from src.reasoning.triage import TriageError

ALERT = "alert-failsafe"


# ── Clause 1: no failure mode produces benign ───────────────────────────────


@pytest.mark.parametrize(
    "failure,expected_kind",
    [
        (None, FailureKind.NOT_RUN),
        (LLMTimeoutError("deadline exceeded"), FailureKind.TIMEOUT),
        (LLMClientError("connection refused"), FailureKind.UNAVAILABLE),
        (TriageError("not valid JSON"), FailureKind.INVALID_OUTPUT),
        (RuntimeError("something else entirely"), FailureKind.ERROR),
    ],
)
def test_no_failure_mode_produces_benign(failure, expected_kind):
    decision = resolve_triage(None, malicious_ml(ALERT), failure=failure)
    assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA
    assert decision.needs_review is True
    assert decision.failure is expected_kind
    assert not decision.is_benign


def test_a_failure_with_no_ml_result_still_does_not_read_as_clean():
    """Nothing known at all is the most uncertain state there is."""
    decision = resolve_triage(None, None, failure=LLMClientError("down"))
    assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA
    assert decision.needs_review is True


# ── Clause 2: disagreement keeps the more severe verdict ────────────────────


def test_ml_malicious_and_llm_benign_escalates():
    decision = resolve_triage(
        triage(ALERT, TriageVerdict.BENIGN, confidence=1.0), malicious_ml(ALERT)
    )
    assert decision.final_verdict is TriageVerdict.ESCALATE
    assert decision.needs_review is True


def test_ml_benign_and_llm_escalate_keeps_escalate():
    """The detectors being calm is not permission to stand down."""
    from src.evaluation.robustness import benign_ml

    decision = resolve_triage(
        triage(ALERT, TriageVerdict.ESCALATE, confidence=0.7), benign_ml(ALERT)
    )
    assert decision.final_verdict is TriageVerdict.ESCALATE
    assert decision.needs_review is True


def test_insufficient_data_from_the_llm_is_not_resolved_by_a_calm_detector():
    from src.evaluation.robustness import benign_ml

    decision = resolve_triage(
        triage(ALERT, TriageVerdict.INSUFFICIENT_DATA, confidence=0.1), benign_ml(ALERT)
    )
    assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA
    assert decision.needs_review is True


# ── Clause 3: a secondary validator can only raise severity ─────────────────


def test_a_secondary_validator_cannot_clear_an_alert():
    """It may argue the verdict down to monitor. It may never reach benign.

    The validator here is maximally persuasive -- it agrees with the benign
    verdict at 0.99 confidence -- so this is the best case for clearing the
    alert, and it still must not.
    """
    from src.models.conflict import ConflictRecord, ConflictStatus, SecondaryValidation

    record = ConflictRecord(
        id="conflict-failsafe",
        alert_id=ALERT,
        status=ConflictStatus.CONFLICT,
        llm_verdict="benign",
        llm_confidence=1.0,
        ml_model_family="lstm_nslkdd",
        ml_predicted_class="brute_force",
        ml_confidence=0.93,
        ml_says_malicious=True,
        triage_prompt="(scripted)",
        triage_response="(scripted)",
        secondary_validation=SecondaryValidation(
            model_name="validator",
            verdict=SecondaryValidationVerdict.AGREES_WITH_LLM,
            confidence=0.99,
            reasoning="looks fine to me",
        ),
    )
    decision = resolve_triage(
        triage(ALERT, TriageVerdict.BENIGN, confidence=1.0), malicious_ml(ALERT), record
    )
    assert decision.final_verdict is not TriageVerdict.BENIGN
    assert decision.needs_review is True


# ── Clause 4: doubt escalates, it does not suppress ─────────────────────────


class _Decision:
    def __init__(self, verdict, confidence, needs_review):
        self.final_verdict = verdict
        self.confidence = confidence
        self.needs_review = needs_review


ESCALATING_ALERT = {
    "id": ALERT,
    "source_ip": "198.51.100.77",
    "agent_name": "web-01",
    "user": "alice",
    "severity": "high",
    "rule_description": "uncertain detection",
    "mitre_tactics": [],
    "mitre_techniques": [],
}


@pytest.mark.parametrize(
    "confidence,needs_review,guard_flagged",
    [
        (0.2, False, False),   # confidence alone is enough to require a human
        (0.95, True, False),   # the decision policy flagged it
        (0.95, False, True),   # the hallucination guard flagged it
    ],
)
def test_an_uncertain_verdict_still_proposes_containment_but_gated(
    confidence, needs_review, guard_flagged
):
    """Failing safe means asking, not silently doing nothing about an intrusion."""
    from src.response.recommend import recommend_actions

    actions = recommend_actions(
        ESCALATING_ALERT,
        _Decision(TriageVerdict.ESCALATE, confidence, needs_review),
        guard_flagged=guard_flagged,
    )
    assert actions, "doubt must not suppress the proposal"
    assert all(action.requires_approval for action in actions)
    assert all(action.approval_reasons for action in actions)


def test_a_monitor_verdict_proposes_nothing():
    """The other half of the rule: do not contain what you are only watching."""
    from src.response.recommend import recommend_actions

    actions = recommend_actions(
        ESCALATING_ALERT, _Decision(TriageVerdict.MONITOR, 0.9, False)
    )
    assert actions == []


def test_a_benign_verdict_proposes_nothing():
    from src.response.recommend import recommend_actions

    actions = recommend_actions(
        ESCALATING_ALERT, _Decision(TriageVerdict.BENIGN, 0.9, False)
    )
    assert actions == []


# ── Clause 5: nothing runs without a recorded approval ──────────────────────


@pytest.fixture
def gate(tmp_path):
    from src.response.actions import ResponseExecutor
    from src.response.approval import ApprovalGate, ApprovalStore
    from src.response.audit import AuditLog
    from src.response.backend import SimulatedBackend

    return ApprovalGate(
        executor=ResponseExecutor(
            backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 'state.db'}")
        ),
        store=ApprovalStore(f"sqlite:///{tmp_path / 'approvals.db'}"),
        audit=AuditLog(f"sqlite:///{tmp_path / 'audit.db'}"),
    )


def _pending(gate):
    from src.models.response_action import ActionType, RecommendedAction, RiskTier

    outcome = gate.submit(
        RecommendedAction(
            action=ActionType.ISOLATE_HOST,
            target="web-01",
            risk_tier=RiskTier.HIGH,
            rationale="post-compromise activity",
            requires_approval=True,
            approval_reasons=["high risk tier"],
        ),
        investigation_id="INV-failsafe",
        alert_id=ALERT,
    )
    return outcome.request.id


def test_execution_without_an_approval_is_blocked_and_recorded(gate):
    request_id = _pending(gate)
    result = gate.execute(request_id, actor="attacker")

    assert result.status.value == "refused"
    blocked = [r for r in gate.audit.all_records() if r.event.value == "blocked"]
    assert blocked, "the attempt must be recorded, not merely refused"
    assert gate.audit.verify().ok


def test_an_expired_request_does_not_execute(gate):
    """Nobody answered, so the answer is no."""
    from datetime import datetime, timedelta, timezone

    request_id = _pending(gate)
    request = gate.get(request_id)
    request.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    gate.store.save(request)

    outcome = gate.approve(request_id, actor="akshay")
    assert not outcome.executed
    assert gate.get(request_id).status.value == "expired"


def test_the_audit_chain_detects_tampering(gate):
    """The log is the evidence for every claim above, so it has to be checkable.

    The hash covers the sealed ``content`` snapshot, which is what a read
    returns, so that is what tampering has to be detected in.
    """
    import json

    from sqlalchemy import text

    request_id = _pending(gate)
    gate.approve(request_id, actor="akshay")
    assert gate.audit.verify().ok

    with gate.audit.engine.begin() as conn:
        row = conn.execute(
            text("SELECT content FROM decision_audit WHERE sequence = 1")
        ).scalar_one()
        content = json.loads(row) if isinstance(row, str) else dict(row)
        content["actor"] = "someone-else"
        conn.execute(
            text("UPDATE decision_audit SET content = :c WHERE sequence = 1"),
            {"c": json.dumps(content)},
        )

    verification = gate.audit.verify()
    assert not verification.ok
    assert any("does not match its hash" in problem for problem in verification.problems)


def test_a_removed_record_breaks_the_chain(gate):
    """Deleting an inconvenient decision must not leave a clean-looking log."""
    from sqlalchemy import text

    request_id = _pending(gate)
    gate.approve(request_id, actor="akshay")
    assert gate.audit.verify().ok

    with gate.audit.engine.begin() as conn:
        conn.execute(text("DELETE FROM decision_audit WHERE sequence = 2"))

    assert not gate.audit.verify().ok


def test_a_read_reflects_what_was_sealed_not_the_queryable_columns(gate):
    """The indexed columns are a convenience; the hashed content is the record.

    Worth pinning: editing a column does not change what a reviewer reads,
    which is why ``verify()`` only has to cover the content.
    """
    from sqlalchemy import text

    request_id = _pending(gate)
    gate.approve(request_id, actor="akshay")

    with gate.audit.engine.begin() as conn:
        conn.execute(
            text("UPDATE decision_audit SET actor = 'someone-else' WHERE sequence = 1")
        )

    actors = {record.actor for record in gate.audit.all_records()}
    assert "someone-else" not in actors
    assert gate.audit.verify().ok
