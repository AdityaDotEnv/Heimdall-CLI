"""Containment actions and the policy enforced around them (issue #116, TG#1).

``ResponseExecutor`` is the only supported way to run a containment action.
Every call goes through the same four steps, in this order:

1. **Validate the target.** A malformed IP never reaches a backend.
2. **Check the allow-list.** Protected assets are refused here, below the LLM
   and below any approval, so no amount of model output or human clicking can
   take the domain controller offline.
3. **Check current state.** Already contained means ``NOOP``, not a second
   containment and not an error.
4. **Apply, and record how to undo it.**

Ordering matters: a protected target is refused before anything is attempted,
and the refusal is a first-class outcome rather than an exception, because the
audit trail in issue #117 has to show that the system declined and why.
"""

from __future__ import annotations

import logging
from typing import Optional

from src.models.response_action import (
    ActionResult,
    ActionStatus,
    ActionType,
    RiskTier,
    ip_risk_tier,
)
from src.response.allowlist import AssetAllowlist, ProtectionVerdict
from src.response.backend import BackendError, ResponseBackend, SimulatedBackend

logger = logging.getLogger(__name__)

#: Tier for each verb, where the verb alone determines it. ``block_ip`` is
#: absent: its tier depends on whether the address is inside our network, so
#: it is computed per target by ``ip_risk_tier``.
_STATIC_TIERS: dict[ActionType, RiskTier] = {
    ActionType.ISOLATE_HOST: RiskTier.HIGH,
    ActionType.DISABLE_ACCOUNT: RiskTier.HIGH,
    # Rollbacks restore service rather than withdraw it. They are LOW because
    # the failure mode of an unnecessary rollback is a containment that has to
    # be re-applied, not an outage.
    ActionType.UNBLOCK_IP: RiskTier.LOW,
    ActionType.RESTORE_HOST: RiskTier.LOW,
    ActionType.ENABLE_ACCOUNT: RiskTier.LOW,
}


def risk_tier_for(action: ActionType, target: str) -> RiskTier:
    """Tier for this action against this specific target."""
    if action is ActionType.BLOCK_IP:
        return ip_risk_tier(target)
    return _STATIC_TIERS.get(action, RiskTier.HIGH)


class ResponseExecutor:
    """Runs containment actions under allow-list and idempotency policy."""

    def __init__(
        self,
        backend: Optional[ResponseBackend] = None,
        allowlist: Optional[AssetAllowlist] = None,
    ) -> None:
        self.backend = backend or SimulatedBackend()
        self.allowlist = allowlist or AssetAllowlist()

    # -- public verbs ---------------------------------------------------

    def block_ip(self, ip: str, **kw) -> ActionResult:
        """Add `ip` to the blocklist."""
        return self._execute(ActionType.BLOCK_IP, ip, self.allowlist.check_ip(ip), **kw)

    def isolate_host(self, host_id: str, **kw) -> ActionResult:
        """Cut `host_id` off the network."""
        return self._execute(
            ActionType.ISOLATE_HOST, host_id, self.allowlist.check_host(host_id), **kw
        )

    def disable_account(self, username: str, **kw) -> ActionResult:
        """Disable `username`."""
        return self._execute(
            ActionType.DISABLE_ACCOUNT, username, self.allowlist.check_account(username), **kw
        )

    # -- rollbacks ------------------------------------------------------

    def unblock_ip(self, ip: str, **kw) -> ActionResult:
        return self._revert(ActionType.BLOCK_IP, ip, **kw)

    def restore_host(self, host_id: str, **kw) -> ActionResult:
        return self._revert(ActionType.ISOLATE_HOST, host_id, **kw)

    def enable_account(self, username: str, **kw) -> ActionResult:
        return self._revert(ActionType.DISABLE_ACCOUNT, username, **kw)

    def rollback(self, result: ActionResult, **kw) -> ActionResult:
        """Undo a previous action, driven from its own result.

        This is what the recovery-time metric in issue #119 measures, and what
        an analyst uses after a containment turns out to be a false positive.
        """
        if result.action.is_rollback:
            return self._refusal(
                result.action, result.target,
                "a rollback cannot itself be rolled back", **kw
            )
        if not result.changed_state:
            # Nothing was contained, so there is nothing to release. Saying so
            # is more useful than attempting a revert that would be a no-op.
            return ActionResult(
                action=result.action.rollback or result.action,
                target=result.target,
                status=ActionStatus.NOOP,
                risk_tier=RiskTier.LOW,
                reversible=False,
                reason=f"original action did not change state ({result.status.value})",
                backend=self.backend.name,
                **kw,
            )
        return self._revert(result.action, result.target, **kw)

    # -- machinery ------------------------------------------------------

    def _execute(
        self,
        action: ActionType,
        target: str,
        protection: ProtectionVerdict,
        *,
        investigation_id: Optional[str] = None,
        actor: str = "auto",
    ) -> ActionResult:
        tier = risk_tier_for(action, target)

        if not protection:
            # Refused, not failed: the system worked as designed. Logged at
            # warning because an attempt to contain a protected asset is worth
            # an operator's attention even though it was blocked.
            logger.warning(
                "response refused: action=%s target=%s reason=%s", action.value, target, protection.reason
            )
            return ActionResult(
                action=action, target=target, status=ActionStatus.REFUSED,
                risk_tier=tier, reversible=False, reason=protection.reason,
                actor=actor, investigation_id=investigation_id, backend=self.backend.name,
            )

        try:
            changed = self.backend.apply(action, target, investigation_id=investigation_id)
        except (BackendError, Exception) as exc:  # a backend fault must not crash the graph
            logger.error("response failed: action=%s target=%s error=%s", action.value, target, exc)
            return ActionResult(
                action=action, target=target, status=ActionStatus.FAILED,
                risk_tier=tier, reversible=False,
                reason=f"{type(exc).__name__}: {exc}",
                actor=actor, investigation_id=investigation_id, backend=self.backend.name,
            )

        return ActionResult(
            action=action,
            target=target,
            status=ActionStatus.SUCCEEDED if changed else ActionStatus.NOOP,
            risk_tier=tier,
            reversible=True,
            # Only a state change produces something to roll back.
            rollback_ref=f"{action.value}:{target}" if changed else None,
            actor=actor,
            investigation_id=investigation_id,
            backend=self.backend.name,
        )

    def _revert(
        self,
        original: ActionType,
        target: str,
        *,
        investigation_id: Optional[str] = None,
        actor: str = "auto",
    ) -> ActionResult:
        rollback_verb = original.rollback or original
        try:
            changed = self.backend.revert(original, target)
        except Exception as exc:
            logger.error("rollback failed: action=%s target=%s error=%s", rollback_verb.value, target, exc)
            return ActionResult(
                action=rollback_verb, target=target, status=ActionStatus.FAILED,
                risk_tier=RiskTier.LOW, reversible=False,
                reason=f"{type(exc).__name__}: {exc}",
                actor=actor, investigation_id=investigation_id, backend=self.backend.name,
            )
        return ActionResult(
            action=rollback_verb,
            target=target,
            status=ActionStatus.SUCCEEDED if changed else ActionStatus.NOOP,
            risk_tier=RiskTier.LOW,
            # A rollback is the end of the chain; re-applying containment is a
            # fresh decision, not an undo of an undo.
            reversible=False,
            reason=None if changed else "target was not contained",
            actor=actor,
            investigation_id=investigation_id,
            backend=self.backend.name,
        )

    def _refusal(self, action: ActionType, target: str, reason: str, **kw) -> ActionResult:
        return ActionResult(
            action=action, target=target, status=ActionStatus.REFUSED,
            risk_tier=risk_tier_for(action, target), reversible=False,
            reason=reason, backend=self.backend.name, **kw,
        )

    # -- reporting ------------------------------------------------------

    def active_containments(self) -> list[dict]:
        return self.backend.active()
