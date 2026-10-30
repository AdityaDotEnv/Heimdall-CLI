"""Containment actions, allow-list protection and rollback (issue #116, TG#1)."""

from __future__ import annotations

import pytest

from src.models.response_action import (
    ActionStatus,
    ActionType,
    RiskTier,
    ip_risk_tier,
)
from src.response.actions import ResponseExecutor, risk_tier_for
from src.response.allowlist import AssetAllowlist
from src.response.backend import ResponseBackend, SimulatedBackend


@pytest.fixture
def executor(tmp_path):
    """An executor whose state lives in a throwaway database."""
    backend = SimulatedBackend(dsn=f"sqlite:///{tmp_path / 'state.db'}")
    return ResponseExecutor(backend=backend, allowlist=AssetAllowlist())


# --------------------------------------------------------------------------- #
# Risk tiers                                                                   #
# --------------------------------------------------------------------------- #


class TestRiskTiers:
    def test_blocking_an_external_address_is_low_risk(self):
        assert ip_risk_tier("45.33.32.156") is RiskTier.LOW

    @pytest.mark.parametrize("ip", ["10.0.0.5", "192.168.1.1", "172.16.0.9", "127.0.0.1"])
    def test_blocking_an_internal_address_is_high_risk(self, ip):
        """Cutting off an internal host can cause the outage it was meant to stop."""
        assert ip_risk_tier(ip) is RiskTier.HIGH

    def test_an_unparseable_target_is_high_risk(self):
        """An unrecognised target is not evidence that the action is safe."""
        assert ip_risk_tier("not-an-ip") is RiskTier.HIGH

    def test_host_and_account_actions_are_always_high_risk(self):
        assert risk_tier_for(ActionType.ISOLATE_HOST, "web-01") is RiskTier.HIGH
        assert risk_tier_for(ActionType.DISABLE_ACCOUNT, "jdoe") is RiskTier.HIGH

    def test_rollbacks_are_low_risk(self):
        """Restoring service cannot cause the outage that withdrawing it can."""
        for action in (ActionType.UNBLOCK_IP, ActionType.RESTORE_HOST, ActionType.ENABLE_ACCOUNT):
            assert risk_tier_for(action, "anything") is RiskTier.LOW


# --------------------------------------------------------------------------- #
# Allow-list protection                                                        #
# --------------------------------------------------------------------------- #


class TestAllowlistProtection:
    """The system must refuse to contain assets that keep the lights on."""

    def test_the_domain_controller_is_never_isolated(self, executor):
        result = executor.isolate_host("dc01")
        assert result.status is ActionStatus.REFUSED
        assert "protected asset" in result.reason

    def test_protection_matches_a_fully_qualified_name(self, executor):
        """An attacker cannot evade protection by using the FQDN."""
        result = executor.isolate_host("dc01.corp.example")
        assert result.status is ActionStatus.REFUSED

    def test_protection_is_case_insensitive(self, executor):
        assert executor.isolate_host("DC01").status is ActionStatus.REFUSED

    def test_privileged_accounts_are_never_disabled(self, executor):
        assert executor.disable_account("root").status is ActionStatus.REFUSED
        assert executor.disable_account("Administrator").status is ActionStatus.REFUSED

    @pytest.mark.parametrize("name", ["CORP\\Administrator", "administrator@corp.example"])
    def test_a_qualified_account_name_is_still_protected(self, executor, name):
        """Domain prefixes and UPN suffixes must not defeat the check."""
        assert executor.disable_account(name).status is ActionStatus.REFUSED

    def test_loopback_is_never_blocked(self, executor):
        """Blocking loopback breaks the host running Heimdall."""
        result = executor.block_ip("127.0.0.1")
        assert result.status is ActionStatus.REFUSED
        assert "protected network" in result.reason

    def test_a_refusal_never_reaches_the_backend(self, executor):
        executor.isolate_host("dc01")
        assert executor.backend.active() == []

    def test_a_refusal_is_not_a_failure(self, executor):
        """The audit trail must distinguish 'we protected an asset' from 'it broke'."""
        result = executor.isolate_host("dc01")
        assert result.status is ActionStatus.REFUSED
        assert result.status is not ActionStatus.FAILED

    def test_the_local_host_protects_itself(self, tmp_path):
        import socket

        backend = SimulatedBackend(dsn=f"sqlite:///{tmp_path / 's.db'}")
        executor = ResponseExecutor(backend=backend, allowlist=AssetAllowlist(protect_self=True))
        assert executor.isolate_host(socket.gethostname()).status is ActionStatus.REFUSED

    def test_configured_entries_extend_rather_than_replace_defaults(self):
        """A deployment must not be able to unprotect loopback by accident."""
        allowlist = AssetAllowlist(hosts=frozenset({"my-crown-jewel"}))
        assert not allowlist.check_host("my-crown-jewel")
        assert not allowlist.check_ip("127.0.0.1")


# --------------------------------------------------------------------------- #
# Validation                                                                   #
# --------------------------------------------------------------------------- #


class TestTargetValidation:
    def test_a_malformed_ip_is_refused(self, executor):
        result = executor.block_ip("999.999.999.999")
        assert result.status is ActionStatus.REFUSED
        assert "not a valid IP" in result.reason

    @pytest.mark.parametrize("target", ["", "   "])
    def test_an_empty_target_is_refused(self, executor, target):
        assert executor.block_ip(target).status is ActionStatus.REFUSED
        assert executor.isolate_host(target).status is ActionStatus.REFUSED
        assert executor.disable_account(target).status is ActionStatus.REFUSED


# --------------------------------------------------------------------------- #
# Execution and idempotency                                                    #
# --------------------------------------------------------------------------- #


class TestExecution:
    def test_blocking_an_ip_succeeds_and_is_recorded(self, executor):
        result = executor.block_ip("45.33.32.156")
        assert result.status is ActionStatus.SUCCEEDED
        assert result.changed_state
        assert result.rollback_ref == "block_ip:45.33.32.156"
        assert executor.backend.is_contained(ActionType.BLOCK_IP, "45.33.32.156")

    def test_repeating_an_action_is_a_noop_not_an_error(self, executor):
        executor.block_ip("45.33.32.156")
        again = executor.block_ip("45.33.32.156")
        assert again.status is ActionStatus.NOOP
        assert not again.changed_state
        assert again.executed

    def test_a_noop_offers_no_rollback_reference(self, executor):
        """Only the decision that changed state owns the undo."""
        executor.block_ip("45.33.32.156")
        assert executor.block_ip("45.33.32.156").rollback_ref is None

    def test_each_verb_reaches_the_backend(self, executor):
        executor.block_ip("45.33.32.156")
        executor.isolate_host("web-01")
        executor.disable_account("jdoe")
        recorded = {(a["action"], a["target"]) for a in executor.active_containments()}
        assert recorded == {
            ("block_ip", "45.33.32.156"),
            ("isolate_host", "web-01"),
            ("disable_account", "jdoe"),
        }

    def test_the_investigation_id_is_carried_onto_the_result(self, executor):
        result = executor.block_ip("45.33.32.156", investigation_id="inv-42")
        assert result.investigation_id == "inv-42"

    def test_a_backend_fault_is_reported_not_raised(self, tmp_path):
        """A broken backend must not abort the investigation graph."""

        class BrokenBackend(ResponseBackend):
            name = "broken"

            def apply(self, action, target, *, investigation_id=None, details=None):
                raise RuntimeError("firewall unreachable")

            def revert(self, action, target):
                raise RuntimeError("firewall unreachable")

            def is_contained(self, action, target):
                return False

            def active(self):
                return []

        executor = ResponseExecutor(backend=BrokenBackend())
        result = executor.block_ip("45.33.32.156")
        assert result.status is ActionStatus.FAILED
        assert "firewall unreachable" in result.reason


# --------------------------------------------------------------------------- #
# Rollback                                                                     #
# --------------------------------------------------------------------------- #


class TestRollback:
    """Every containment must be reversible — it is the recovery-time metric."""

    @pytest.mark.parametrize(
        "apply_name,target,rollback_name,expected_verb",
        [
            ("block_ip", "45.33.32.156", "unblock_ip", ActionType.UNBLOCK_IP),
            ("isolate_host", "web-01", "restore_host", ActionType.RESTORE_HOST),
            ("disable_account", "jdoe", "enable_account", ActionType.ENABLE_ACCOUNT),
        ],
    )
    def test_every_action_can_be_undone(
        self, executor, apply_name, target, rollback_name, expected_verb
    ):
        applied = getattr(executor, apply_name)(target)
        assert applied.status is ActionStatus.SUCCEEDED

        undone = getattr(executor, rollback_name)(target)
        assert undone.status is ActionStatus.SUCCEEDED
        assert undone.action is expected_verb
        assert executor.active_containments() == []

    def test_rollback_can_be_driven_from_the_original_result(self, executor):
        applied = executor.isolate_host("web-01")
        undone = executor.rollback(applied)
        assert undone.action is ActionType.RESTORE_HOST
        assert undone.status is ActionStatus.SUCCEEDED

    def test_undoing_something_never_applied_is_a_noop(self, executor):
        result = executor.unblock_ip("45.33.32.156")
        assert result.status is ActionStatus.NOOP
        assert "not contained" in result.reason

    def test_rolling_back_a_refusal_changes_nothing(self, executor):
        """There is nothing to undo when the action was declined."""
        refused = executor.isolate_host("dc01")
        result = executor.rollback(refused)
        assert result.status is ActionStatus.NOOP
        assert "did not change state" in result.reason

    def test_a_rollback_cannot_itself_be_rolled_back(self, executor):
        applied = executor.block_ip("45.33.32.156")
        undone = executor.rollback(applied)
        assert executor.rollback(undone).status is ActionStatus.REFUSED

    def test_containment_can_be_reapplied_after_rollback(self, executor):
        """Re-containing is a fresh decision, not an undo of an undo."""
        executor.block_ip("45.33.32.156")
        executor.unblock_ip("45.33.32.156")
        again = executor.block_ip("45.33.32.156")
        assert again.status is ActionStatus.SUCCEEDED


# --------------------------------------------------------------------------- #
# Backend contract                                                             #
# --------------------------------------------------------------------------- #


class TestSimulatedBackend:
    def test_it_touches_nothing_outside_its_own_database(self, tmp_path):
        """The default backend is what makes the demo safe to run anywhere."""
        db = tmp_path / "state.db"
        backend = SimulatedBackend(dsn=f"sqlite:///{db}")
        backend.apply(ActionType.BLOCK_IP, "45.33.32.156")
        assert db.exists()
        assert backend.is_contained(ActionType.BLOCK_IP, "45.33.32.156")

    def test_state_survives_a_new_connection(self, tmp_path):
        dsn = f"sqlite:///{tmp_path / 'state.db'}"
        SimulatedBackend(dsn=dsn).apply(ActionType.ISOLATE_HOST, "web-01")
        assert SimulatedBackend(dsn=dsn).is_contained(ActionType.ISOLATE_HOST, "web-01")

    def test_clear_removes_every_containment(self, tmp_path):
        backend = SimulatedBackend(dsn=f"sqlite:///{tmp_path / 'state.db'}")
        backend.apply(ActionType.BLOCK_IP, "1.2.3.4")
        backend.apply(ActionType.ISOLATE_HOST, "web-01")
        assert backend.clear() == 2
        assert backend.active() == []
