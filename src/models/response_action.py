"""Models for containment actions and their outcomes (issue #116, TG#1).

A response action is the first thing Heimdall does that *changes the world*
rather than describing it, so the vocabulary here is deliberately careful
about three distinctions that a coarser model would blur:

``REFUSED`` is not ``FAILED``
    Declining to isolate the domain controller is the system working, not
    breaking. The approval gate and audit trail (issue #117) have to be able
    to tell "we protected a critical asset" apart from "the backend threw",
    and a single error status makes that impossible after the fact.

``NOOP`` is not ``SUCCEEDED``
    Actions are idempotent: re-blocking an already-blocked IP is safe. But an
    audit reader needs to know whether *this* decision changed anything, so a
    no-op says so instead of claiming a containment it did not perform.

Risk tier belongs to the *action plus its target*, not the action alone
    ``block_ip`` against an external scanner is routine. The same call against
    an internal address can cut a production host off the network, so the tier
    is computed per target rather than hard-coded per verb.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class RiskTier(str, Enum):
    """How much damage this action could do if it is wrong.

    The tier drives the approval gate in issue #117: ``LOW`` may execute
    automatically, ``HIGH`` always needs a human decision.
    """

    LOW = "low"
    HIGH = "high"


class ActionType(str, Enum):
    """Containment verbs, paired with the rollback that undoes each one."""

    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    DISABLE_ACCOUNT = "disable_account"
    # Rollbacks. Separate verbs rather than a flag so the audit trail reads as
    # a sequence of discrete decisions, which is what a reviewer needs.
    UNBLOCK_IP = "unblock_ip"
    RESTORE_HOST = "restore_host"
    ENABLE_ACCOUNT = "enable_account"

    @property
    def rollback(self) -> Optional["ActionType"]:
        """The action that reverses this one, or None if it is itself a rollback."""
        return _ROLLBACK_OF.get(self)

    @property
    def is_rollback(self) -> bool:
        return self in _ROLLBACK_OF.values()


_ROLLBACK_OF: dict[ActionType, ActionType] = {
    ActionType.BLOCK_IP: ActionType.UNBLOCK_IP,
    ActionType.ISOLATE_HOST: ActionType.RESTORE_HOST,
    ActionType.DISABLE_ACCOUNT: ActionType.ENABLE_ACCOUNT,
}


class ActionStatus(str, Enum):
    """Outcome of one attempted action."""

    SUCCEEDED = "succeeded"  # state changed
    NOOP = "noop"  # already in the requested state; nothing to do
    REFUSED = "refused"  # policy said no (protected asset, invalid target)
    FAILED = "failed"  # the backend could not carry it out


class ActionResult(BaseModel):
    """What happened when one action was attempted.

    This is the unit the audit trail records and the unit a rollback is driven
    from, so it carries enough to reconstruct the decision without the
    surrounding investigation state.
    """

    action: ActionType
    target: str
    status: ActionStatus
    risk_tier: RiskTier
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    #: False for a rollback verb, and for anything the backend cannot undo.
    reversible: bool = True
    #: Identifier a later rollback is issued against. Present only when this
    #: action actually changed state and can be undone.
    rollback_ref: Optional[str] = None

    #: Always populated for REFUSED and FAILED; the audit export shows it
    #: verbatim so a reviewer sees the system's own stated reason.
    reason: Optional[str] = None
    #: "auto" for policy-driven execution, otherwise the approver's identity.
    actor: str = "auto"
    #: The investigation this action belongs to, when it came from one.
    investigation_id: Optional[str] = None
    backend: str = "simulated"

    @property
    def changed_state(self) -> bool:
        """Whether this action actually altered the environment."""
        return self.status is ActionStatus.SUCCEEDED

    @property
    def executed(self) -> bool:
        """Whether the action ran at all (as opposed to being refused/failed)."""
        return self.status in (ActionStatus.SUCCEEDED, ActionStatus.NOOP)


class RecommendedAction(BaseModel):
    """One action the system proposes, with the evidence that prompted it.

    Recommendations are produced from a verdict; they are not executed until
    the policy (and, for HIGH tier, a human) says so.
    """

    action: ActionType
    target: str
    risk_tier: RiskTier
    #: Human-readable justification, shown in the approval prompt.
    rationale: str
    #: ATT&CK tactic/technique IDs that motivated this recommendation.
    mitre_refs: list[str] = Field(default_factory=list)
    #: Set when policy requires a human decision regardless of tier -- a
    #: low-confidence verdict, or one the hallucination guard flagged.
    requires_approval: bool = False
    approval_reasons: list[str] = Field(default_factory=list)

    def model_post_init(self, _context: Any) -> None:
        # A HIGH-tier action always needs approval; callers should never be
        # able to construct one that claims otherwise.
        if self.risk_tier is RiskTier.HIGH:
            self.requires_approval = True


def ip_risk_tier(ip: str) -> RiskTier:
    """Tier for blocking `ip`: HIGH inside our own network, LOW outside it.

    Blocking an external scanner is routine containment. Blocking an internal
    address can sever a production host from the network and cause the outage
    it was meant to prevent, so it is treated as a high-impact decision.
    A value that does not parse as an address is treated as HIGH: an
    unrecognised target is not evidence that the action is safe.
    """
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return RiskTier.HIGH
    if parsed.is_private or parsed.is_loopback or parsed.is_link_local:
        return RiskTier.HIGH
    return RiskTier.LOW
