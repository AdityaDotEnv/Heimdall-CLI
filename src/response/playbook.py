"""The playbook registry: what may actually be executed (issue #160, QoL#9).

A language model can propose anything. This is the list of defensive actions
the system is *able* to carry out, and nothing outside it executes -- which is
the issue's rule 5 and the structural reason a model cannot talk this system
into running something arbitrary.

The distinction that matters: :mod:`src.mitigation.knowledge_base` holds
*advice* -- "reset the credentials", "audit the elevation path" -- most of which
a human performs. This holds *executable* actions, each bound to an
``ActionType`` the response backend implements. Advice is much broader than
capability, and conflating the two is how a system ends up appearing to offer
automation it does not have.

Every entry declares its blast radius, whether it can be undone, and whether a
human must authorise it. The four disruptive verbs the issue names -- host
isolation, firewall changes, account disabling, process termination -- are all
``requires_approval``, and nothing can configure that away.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional

from src.models.response_action import ActionType, RiskTier

logger = logging.getLogger(__name__)


class ExecutionMode(str, Enum):
    """How far a response run is permitted to go."""

    #: Prepare and show, execute nothing. The issue's rule 10.
    DRY_RUN = "dry_run"
    #: Prepare, validate, present for approval. Executes only what a human
    #: approves. The issue's "pseudo-automation" mode, and the default.
    APPROVAL_REQUIRED = "approval_required"
    #: Permits auto-execution of entries that allow it. Still cannot
    #: auto-execute anything marked requires_approval.
    POLICY = "policy"


@dataclass(frozen=True)
class PlaybookAction:
    """One defensive action this system can actually perform."""

    id: str
    action: ActionType
    summary: str
    #: What this does to the target, in operational terms. Shown before approval.
    expected_effect: str
    #: What it costs if it is wrong. Shown before approval.
    operational_risk: str
    risk_tier: RiskTier
    reversible: bool
    #: The reversing action, where there is one.
    reverses_with: Optional[ActionType] = None
    #: True for anything that can cause an outage. Never auto-executed.
    requires_approval: bool = True
    #: What the target must look like, for validation before preparing.
    target_kind: str = "string"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action.value,
            "summary": self.summary,
            "expected_effect": self.expected_effect,
            "operational_risk": self.operational_risk,
            "risk_tier": self.risk_tier.value,
            "reversible": self.reversible,
            "reverses_with": self.reverses_with.value if self.reverses_with else None,
            "requires_approval": self.requires_approval,
            "target_kind": self.target_kind,
        }


#: Every executable action. Short on purpose -- this is capability, not advice,
#: and a registry that listed aspirations would misrepresent what the system
#: can do.
PLAYBOOK: tuple[PlaybookAction, ...] = (
    PlaybookAction(
        id="PB-BLOCK-IP",
        action=ActionType.BLOCK_IP,
        summary="Block an address at the enforcement point",
        expected_effect="traffic to and from the address is dropped",
        operational_risk=(
            "a shared or internal address also blocks legitimate traffic; blocking an internal "
            "address can cause the outage the block was meant to prevent"
        ),
        risk_tier=RiskTier.HIGH,
        reversible=True,
        reverses_with=ActionType.UNBLOCK_IP,
        requires_approval=True,
        target_kind="ip",
    ),
    PlaybookAction(
        id="PB-ISOLATE-HOST",
        action=ActionType.ISOLATE_HOST,
        summary="Remove a host from the network",
        expected_effect="the host loses network connectivity; its services become unreachable",
        operational_risk=(
            "every service the host provides goes down, and remote administration of it is lost"
        ),
        risk_tier=RiskTier.HIGH,
        reversible=True,
        reverses_with=ActionType.RESTORE_HOST,
        requires_approval=True,
        target_kind="host",
    ),
    PlaybookAction(
        id="PB-DISABLE-ACCOUNT",
        action=ActionType.DISABLE_ACCOUNT,
        summary="Disable an account",
        expected_effect="the account cannot authenticate anywhere until re-enabled",
        operational_risk=(
            "the real owner is locked out; a service account takes its automation down with it"
        ),
        risk_tier=RiskTier.HIGH,
        reversible=True,
        reverses_with=ActionType.ENABLE_ACCOUNT,
        requires_approval=True,
        target_kind="account",
    ),
    PlaybookAction(
        id="PB-UNBLOCK-IP",
        action=ActionType.UNBLOCK_IP,
        summary="Withdraw an address block",
        expected_effect="traffic to and from the address is permitted again",
        operational_risk="restores access for an address that may still be hostile",
        risk_tier=RiskTier.LOW,
        reversible=True,
        reverses_with=ActionType.BLOCK_IP,
        # A rollback restores service rather than withdrawing it, so policy may
        # run it. The failure mode is a containment that has to be re-applied,
        # not an outage.
        requires_approval=False,
        target_kind="ip",
    ),
    PlaybookAction(
        id="PB-RESTORE-HOST",
        action=ActionType.RESTORE_HOST,
        summary="Return an isolated host to the network",
        expected_effect="the host regains connectivity",
        operational_risk="returns a host to the network that may still be compromised",
        risk_tier=RiskTier.LOW,
        reversible=True,
        reverses_with=ActionType.ISOLATE_HOST,
        requires_approval=False,
        target_kind="host",
    ),
    PlaybookAction(
        id="PB-ENABLE-ACCOUNT",
        action=ActionType.ENABLE_ACCOUNT,
        summary="Re-enable a disabled account",
        expected_effect="the account can authenticate again",
        operational_risk="restores an account whose credentials may still be compromised",
        risk_tier=RiskTier.LOW,
        reversible=True,
        reverses_with=ActionType.DISABLE_ACCOUNT,
        requires_approval=False,
        target_kind="account",
    ),
)

#: The verbs the issue names as never-automatic. Asserted against the registry
#: by a test, so adding an entry that contradicts this fails the build.
NEVER_AUTOMATIC: frozenset[ActionType] = frozenset({
    ActionType.BLOCK_IP, ActionType.ISOLATE_HOST, ActionType.DISABLE_ACCOUNT,
})


def lookup_action(action: ActionType | str) -> Optional[PlaybookAction]:
    """The playbook entry for a verb, or None if it is not executable."""
    wanted = getattr(action, "value", action)
    for entry in PLAYBOOK:
        if entry.action.value == wanted:
            return entry
    return None


def is_executable(action: ActionType | str) -> bool:
    """Whether this verb is in the playbook at all.

    The gate the issue's rule 5 describes: a model proposing something outside
    the registry gets a refusal rather than an attempt.
    """
    return lookup_action(action) is not None


def executable_actions() -> tuple[ActionType, ...]:
    return tuple(entry.action for entry in PLAYBOOK)


# ── Validation before preparing ─────────────────────────────────────────────


@dataclass
class ValidationResult:
    """Whether a proposed action is well-formed enough to prepare."""

    valid: bool
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"valid": self.valid, "problems": list(self.problems)}


def validate_target(entry: PlaybookAction, target: str) -> ValidationResult:
    """Check the target against what the action expects.

    Parameter validation is the issue's rule 6, and it is not cosmetic: an
    empty or malformed target reaching a backend is how the wrong thing gets
    contained. The allow-list in ``AssetAllowlist`` is a separate, later check
    on *whether* this target may be touched; this one is about whether the
    value is even the right shape.
    """
    problems: list[str] = []
    value = (target or "").strip()

    if not value:
        return ValidationResult(False, [f"{entry.action.value} needs a target"])

    if entry.target_kind == "ip":
        import ipaddress

        try:
            ipaddress.ip_address(value)
        except ValueError:
            problems.append(f"{value!r} is not a valid IP address")
    elif entry.target_kind == "host":
        if any(character in value for character in " \t\n/\\"):
            problems.append(f"{value!r} does not look like a hostname")
    elif entry.target_kind == "account":
        if any(character in value for character in " \t\n"):
            problems.append(f"{value!r} does not look like an account name")

    return ValidationResult(not problems, problems)
