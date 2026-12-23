"""Approval gate and decision audit trail (issue #117, TG#2).

The acceptance criteria name five guarantees. Each has a section here:

1. a HIGH-risk action can never execute without an approval record;
2. rejection and timeout paths behave;
3. the audit log is append-only and tamper-evident;
4. every decision, automated or human, appears in the export;
5. low-confidence or guard-flagged verdicts need approval even at LOW tier.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from src.models.approval import ApprovalStatus, AuditEvent
from src.models.response_action import ActionType, RecommendedAction, RiskTier
from src.response.actions import ResponseExecutor
from src.response.approval import ApprovalError, ApprovalGate, ApprovalStore
from src.response.audit import AuditLog
from src.response.backend import SimulatedBackend

UTC = timezone.utc


@pytest.fixture
def gate(tmp_path):
    return ApprovalGate(
        executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 'state.db'}")),
        store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'appr.db'}"),
        audit=AuditLog(dsn=f"sqlite:///{tmp_path / 'audit.db'}"),
        timeout_seconds=900,
    )


def low_risk(target="45.33.32.156", **kw):
    return RecommendedAction(
        action=ActionType.BLOCK_IP, target=target, risk_tier=RiskTier.LOW,
        rationale="external brute-force source", **kw,
    )


def high_risk(target="web-01", **kw):
    return RecommendedAction(
        action=ActionType.ISOLATE_HOST, target=target, risk_tier=RiskTier.HIGH,
        rationale="lateral movement observed", **kw,
    )


def events_of(gate):
    return [r.event for r in gate.audit.all_records()]


# --------------------------------------------------------------------------- #
# 1. A HIGH-risk action never executes without an approval record              #
# --------------------------------------------------------------------------- #


class TestHighRiskRequiresApproval:
    def test_a_high_risk_action_does_not_execute_on_submission(self, gate):
        outcome = gate.submit(high_risk())
        assert outcome.request.status is ApprovalStatus.PENDING
        assert not outcome.executed
        assert gate.executor.active_containments() == []

    def test_pending_approval_notifies_the_configured_listener(self, gate):
        notified = []
        configured_gate = ApprovalGate(
            executor=gate.executor,
            store=gate.store,
            audit=gate.audit,
            on_approval_requested=notified.append,
        )

        outcome = configured_gate.submit(high_risk())

        assert notified == [outcome.request]

    def test_direct_execution_without_approval_is_refused(self, gate):
        """The bypass attempt the acceptance criteria ask for."""
        outcome = gate.submit(high_risk())

        result = gate.execute(outcome.request.id, actor="attacker")

        assert result.status.value == "refused"
        assert "no recorded approval" in result.reason
        assert gate.executor.active_containments() == []

    def test_a_bypass_attempt_is_itself_recorded(self, gate):
        """A reviewer has to be able to see that someone tried."""
        outcome = gate.submit(high_risk())
        gate.execute(outcome.request.id, actor="attacker")

        blocked = [r for r in gate.audit.all_records() if r.event is AuditEvent.BLOCKED]
        assert len(blocked) == 1
        assert blocked[0].actor == "attacker"

    def test_mutating_the_request_object_does_not_grant_permission(self, gate):
        """The gate consults the audit log, not the caller's copy."""
        outcome = gate.submit(high_risk())
        forged = outcome.request
        forged.status = ApprovalStatus.APPROVED  # local lie
        gate.store.save(forged)

        result = gate.execute(forged.id, actor="attacker")

        assert result.status.value == "refused"
        assert gate.executor.active_containments() == []

    def test_approval_then_execution_works(self, gate):
        outcome = gate.submit(high_risk())
        approved = gate.approve(outcome.request.id, actor="akshay", reason="confirmed")

        assert approved.request.status is ApprovalStatus.APPROVED
        assert approved.result.status.value == "succeeded"
        assert gate.executor.backend.is_contained(ActionType.ISOLATE_HOST, "web-01")

    def test_an_unknown_request_id_is_an_error_not_a_silent_pass(self, gate):
        with pytest.raises(ApprovalError):
            gate.approve("apr-does-not-exist", actor="akshay")


# --------------------------------------------------------------------------- #
# 2. Rejection and timeout                                                     #
# --------------------------------------------------------------------------- #


class TestRejectionAndTimeout:
    def test_rejection_executes_nothing(self, gate):
        outcome = gate.submit(high_risk())
        rejected = gate.reject(outcome.request.id, actor="akshay", reason="known pen test")

        assert rejected.request.status is ApprovalStatus.REJECTED
        assert rejected.result is None
        assert gate.executor.active_containments() == []

    def test_the_rejection_reason_is_recorded(self, gate):
        outcome = gate.submit(high_risk())
        gate.reject(outcome.request.id, actor="akshay", reason="known pen test")

        record = [r for r in gate.audit.all_records() if r.event is AuditEvent.REJECTED][0]
        assert record.reason == "known pen test"
        assert record.actor == "akshay"

    def test_a_decided_request_cannot_be_decided_again(self, gate):
        outcome = gate.submit(high_risk())
        gate.reject(outcome.request.id, actor="akshay")
        with pytest.raises(ApprovalError):
            gate.approve(outcome.request.id, actor="someone-else")

    def test_expiry_does_not_act(self, tmp_path):
        """Silence from an unattended console is not consent."""
        gate = ApprovalGate(
            executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")),
            store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'a.db'}"),
            audit=AuditLog(dsn=f"sqlite:///{tmp_path / 'au.db'}"),
            timeout_seconds=1,
        )
        outcome = gate.submit(high_risk())

        expired = gate.expire_due(now=datetime.now(UTC) + timedelta(seconds=2))

        assert [r.id for r in expired] == [outcome.request.id]
        assert gate.get(outcome.request.id).status is ApprovalStatus.EXPIRED
        assert gate.executor.active_containments() == []

    def test_approving_an_expired_request_does_not_execute_it(self, tmp_path):
        gate = ApprovalGate(
            executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")),
            store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'a.db'}"),
            audit=AuditLog(dsn=f"sqlite:///{tmp_path / 'au.db'}"),
            timeout_seconds=-1,  # already past its deadline on creation
        )
        outcome = gate.submit(high_risk())
        # A negative timeout disables the deadline, so force one in the past.
        request = gate.get(outcome.request.id)
        request.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        gate.store.save(request)

        result = gate.approve(outcome.request.id, actor="akshay")

        assert result.request.status is ApprovalStatus.EXPIRED
        assert gate.executor.active_containments() == []

    def test_expiry_is_recorded_with_its_reason(self, tmp_path):
        gate = ApprovalGate(
            executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")),
            store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'a.db'}"),
            audit=AuditLog(dsn=f"sqlite:///{tmp_path / 'au.db'}"),
            timeout_seconds=1,
        )
        gate.submit(high_risk())
        gate.expire_due(now=datetime.now(UTC) + timedelta(seconds=2))

        assert AuditEvent.EXPIRED in events_of(gate)


# --------------------------------------------------------------------------- #
# 3. The audit log is append-only and tamper-evident                           #
# --------------------------------------------------------------------------- #


class TestAuditIntegrity:
    def test_a_clean_chain_verifies(self, gate):
        gate.submit(low_risk())
        gate.submit(high_risk())
        assert gate.audit.verify().ok

    def test_editing_a_record_breaks_the_chain(self, tmp_path):
        """Rewriting history to turn a block into an approval must be visible."""
        audit_path = tmp_path / "audit.db"
        gate = ApprovalGate(
            executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")),
            store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'a.db'}"),
            audit=AuditLog(dsn=f"sqlite:///{audit_path}"),
        )
        gate.submit(high_risk())
        assert gate.audit.verify().ok

        con = sqlite3.connect(audit_path)
        row = con.execute("SELECT content FROM decision_audit WHERE sequence=1").fetchone()
        content = json.loads(row[0]) if isinstance(row[0], str) else row[0]
        content["actor"] = "someone-else"
        con.execute("UPDATE decision_audit SET content=? WHERE sequence=1", (json.dumps(content),))
        con.commit()
        con.close()

        verification = gate.audit.verify()
        assert not verification.ok
        assert "does not match its hash" in verification.summary()

    def test_deleting_a_record_breaks_the_chain(self, tmp_path):
        audit_path = tmp_path / "audit.db"
        gate = ApprovalGate(
            executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")),
            store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'a.db'}"),
            audit=AuditLog(dsn=f"sqlite:///{audit_path}"),
        )
        gate.submit(low_risk())

        con = sqlite3.connect(audit_path)
        con.execute("DELETE FROM decision_audit WHERE sequence=2")
        con.commit()
        con.close()

        verification = gate.audit.verify()
        assert not verification.ok
        assert "sequence gap" in verification.summary()

    def test_records_are_chained_to_their_predecessor(self, gate):
        gate.submit(low_risk())
        records = gate.audit.all_records()
        assert records[0].previous_hash is None
        for earlier, later in zip(records, records[1:]):
            assert later.previous_hash == earlier.record_hash

    def test_the_log_has_no_update_or_delete_api(self):
        """Append-only is enforced by there being no other way in."""
        assert not hasattr(AuditLog, "update")
        assert not hasattr(AuditLog, "delete")

    def test_a_caller_cannot_choose_its_own_position_in_the_chain(self, gate):
        """Sequence and hashes are assigned by the log, not the caller."""
        from src.models.approval import AuditRecord

        gate.audit.append(AuditRecord(sequence=999, event=AuditEvent.RECOMMENDED))
        assert gate.audit.all_records()[-1].sequence == 1


# --------------------------------------------------------------------------- #
# 4. Every decision appears in the export                                      #
# --------------------------------------------------------------------------- #


class TestAuditExport:
    def test_an_auto_approved_action_is_in_the_history(self, gate):
        """No decision is implicit, including the ones a human never saw."""
        gate.submit(low_risk(), investigation_id="inv-1")
        events = events_of(gate)
        assert AuditEvent.RECOMMENDED in events
        assert AuditEvent.AUTO_APPROVED in events
        assert AuditEvent.EXECUTED in events

    def test_the_full_human_decision_path_is_in_the_history(self, gate):
        outcome = gate.submit(high_risk(), investigation_id="inv-1")
        gate.approve(outcome.request.id, actor="akshay", reason="confirmed")

        events = events_of(gate)
        assert AuditEvent.APPROVAL_REQUESTED in events
        assert AuditEvent.APPROVED in events
        assert AuditEvent.EXECUTED in events

    def test_the_export_is_scoped_to_one_case(self, gate):
        gate.submit(low_risk(), investigation_id="inv-1", alert_id="a1")
        gate.submit(low_risk("9.9.9.9"), investigation_id="inv-2", alert_id="a2")

        export = gate.audit.export(investigation_id="inv-1")

        assert export["decision_count"] == 3
        assert {d["investigation_id"] for d in export["decisions"]} == {"inv-1"}

    def test_the_export_states_whether_the_chain_verified(self, gate):
        gate.submit(low_risk(), investigation_id="inv-1")
        export = gate.audit.export(investigation_id="inv-1")
        assert export["chain_verified"] is True
        assert "intact" in export["chain_summary"]

    def test_the_export_names_who_decided_and_why(self, gate):
        outcome = gate.submit(high_risk(), investigation_id="inv-1")
        gate.approve(outcome.request.id, actor="akshay", reason="confirmed lateral movement")

        approved = [
            d for d in gate.audit.export(investigation_id="inv-1")["decisions"]
            if d["event"] == "approved"
        ]
        assert approved[0]["actor"] == "akshay"
        assert approved[0]["reason"] == "confirmed lateral movement"

    def test_the_execution_outcome_is_recorded(self, gate):
        gate.submit(low_risk(), investigation_id="inv-1")
        executed = [r for r in gate.audit.all_records() if r.event is AuditEvent.EXECUTED][0]
        assert executed.execution_status == "succeeded"


# --------------------------------------------------------------------------- #
# 5. Doubt requires approval even at LOW tier                                  #
# --------------------------------------------------------------------------- #


class TestDoubtRequiresApproval:
    def test_a_confident_low_risk_action_runs_automatically(self, gate):
        outcome = gate.submit(low_risk())
        assert outcome.request.status is ApprovalStatus.AUTO_APPROVED
        assert outcome.executed

    def test_a_flagged_low_risk_action_waits_for_a_human(self, gate):
        flagged = low_risk(
            requires_approval=True,
            approval_reasons=["verdict confidence 40% is below 60%"],
        )
        outcome = gate.submit(flagged)

        assert outcome.request.status is ApprovalStatus.PENDING
        assert not outcome.executed
        assert gate.executor.active_containments() == []

    def test_the_flagging_reason_reaches_the_analyst(self, gate):
        flagged = low_risk(
            requires_approval=True,
            approval_reasons=["guard flagged the verdict"],
        )
        gate.submit(flagged)

        pending = gate.pending()[0]
        assert "guard flagged the verdict" in pending.approval_reasons


# --------------------------------------------------------------------------- #
# Analyst-facing detail                                                        #
# --------------------------------------------------------------------------- #


class TestPendingPresentation:
    def test_a_pending_request_carries_its_decision_evidence(self, gate):
        gate.submit(
            high_risk(), investigation_id="inv-1", alert_id="a1",
            verdict="escalate", confidence=0.92, guard_status="clean",
        )
        request = gate.pending()[0]
        assert request.verdict == "escalate"
        assert request.confidence == 0.92
        assert request.guard_status == "clean"

    def test_every_action_states_its_blast_radius(self, gate):
        gate.submit(high_risk())
        assert "unreachable" in gate.pending()[0].blast_radius

    def test_a_request_can_be_addressed_by_id_prefix(self, gate):
        outcome = gate.submit(high_risk())
        assert gate.resolve(outcome.request.id[:8]).id == outcome.request.id

    def test_an_ambiguous_prefix_resolves_to_nothing(self, gate):
        gate.submit(high_risk("web-01"))
        gate.submit(high_risk("web-02"))
        assert gate.resolve("apr-") is None

    def test_pending_expires_stale_requests_as_a_side_effect(self, tmp_path):
        """Listing must not show something the system would refuse to run."""
        gate = ApprovalGate(
            executor=ResponseExecutor(backend=SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")),
            store=ApprovalStore(dsn=f"sqlite:///{tmp_path / 'a.db'}"),
            audit=AuditLog(dsn=f"sqlite:///{tmp_path / 'au.db'}"),
            timeout_seconds=1,
        )
        request = gate.submit(high_risk()).request
        stale = gate.get(request.id)
        stale.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        gate.store.save(stale)

        assert gate.pending() == []
