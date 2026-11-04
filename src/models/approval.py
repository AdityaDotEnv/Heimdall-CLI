"""Approval requests and audit records (issue #117, TG#2).

Two objects, with different jobs:

``ApprovalRequest`` is *mutable state* -- it starts pending and ends approved,
rejected or expired. It is what the ``pending`` command lists and what an
analyst acts on.

``AuditRecord`` is *immutable history* -- one line per decision, chained by
hash to the one before it. Nothing ever updates an audit record; a change of
mind is a new record. That is what makes the log answerable after the fact:
"who approved isolating that host, on what evidence, and when" has exactly one
answer, and an edit to the stored history is detectable.

The expiry default is deliberately asymmetric. A request that nobody answers
becomes ``EXPIRED`` and the action does **not** run. Silence is not consent:
an unattended console must not be able to take a host off the network.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from src.models.response_action import ActionType, RiskTier


class ApprovalStatus(str, Enum):
    """Where a request stands."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    #: Nobody answered within the timeout. The action is not performed.
    EXPIRED = "expired"
    #: Policy allowed it without asking: LOW tier, confident verdict, guard clean.
    AUTO_APPROVED = "auto_approved"

    @property
    def permits_execution(self) -> bool:
        return self in (ApprovalStatus.APPROVED, ApprovalStatus.AUTO_APPROVED)

    @property
    def is_final(self) -> bool:
        return self is not ApprovalStatus.PENDING


class AuditEvent(str, Enum):
    """What happened. One per audit record."""

    #: An incident was detected. Carries no action: it is the timestamp an
    #: evaluation harness measures detection latency from (issue #119), and
    #: the first thing a reviewer wants when asking when we knew.
    DETECTED = "detected"
    RECOMMENDED = "recommended"  # the system proposed an action
    APPROVAL_REQUESTED = "approval_requested"  # it needs a human
    AUTO_APPROVED = "auto_approved"  # policy allowed it without asking
    APPROVED = "approved"  # a human allowed it
    REJECTED = "rejected"  # a human refused it
    EXPIRED = "expired"  # nobody answered in time
    EXECUTED = "executed"  # the action ran (status carries the outcome)
    ROLLED_BACK = "rolled_back"
    #: An attempt to execute without a valid approval. Should never appear in a
    #: healthy system, which is exactly why it is recorded rather than dropped.
    BLOCKED = "blocked"


DEFAULT_APPROVAL_TIMEOUT_SECONDS = 900  # 15 minutes


class ApprovalRequest(BaseModel):
    """A proposed action waiting on a human decision.

    Carries the evidence the analyst needs to decide without going and looking
    it up: what will happen, to what, how confident the system is, what the
    guard said, and how much blast radius the action has.
    """

    id: str
    investigation_id: Optional[str] = None
    alert_id: Optional[str] = None

    action: ActionType
    target: str
    risk_tier: RiskTier
    rationale: str
    mitre_refs: list[str] = Field(default_factory=list)

    #: Why this needed a human at all. Empty for a plain HIGH-tier action;
    #: populated when a LOW-tier one was escalated by doubt.
    approval_reasons: list[str] = Field(default_factory=list)

    #: Decision evidence, copied in so the request is self-contained.
    verdict: Optional[str] = None
    confidence: Optional[float] = None
    guard_status: Optional[str] = None
    alert_summary: Optional[str] = None

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None

    status: ApprovalStatus = ApprovalStatus.PENDING
    decided_by: Optional[str] = None
    decided_at: Optional[datetime] = None
    decision_reason: Optional[str] = None

    @property
    def blast_radius(self) -> str:
        """One line on what this action costs if it is wrong."""
        return _BLAST_RADIUS.get(self.action, "effect depends on the target")

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        if self.expires_at is None or self.status.is_final:
            return False
        return (now or datetime.now(timezone.utc)) >= self.expires_at

    def seconds_remaining(self, now: Optional[datetime] = None) -> Optional[float]:
        if self.expires_at is None:
            return None
        delta = (self.expires_at - (now or datetime.now(timezone.utc))).total_seconds()
        return max(0.0, delta)

    @staticmethod
    def expiry_from(created: datetime, timeout_seconds: int) -> Optional[datetime]:
        """A deadline, or None when the deployment disabled timeouts."""
        if timeout_seconds <= 0:
            return None
        return created + timedelta(seconds=timeout_seconds)


_BLAST_RADIUS: dict[ActionType, str] = {
    ActionType.BLOCK_IP: "drops traffic to and from this address",
    ActionType.ISOLATE_HOST: "removes the host from the network; running services become unreachable",
    ActionType.DISABLE_ACCOUNT: "the account cannot authenticate anywhere until re-enabled",
    ActionType.UNBLOCK_IP: "restores traffic to and from this address",
    ActionType.RESTORE_HOST: "returns the host to the network",
    ActionType.ENABLE_ACCOUNT: "the account can authenticate again",
}


class AuditRecord(BaseModel):
    """One immutable line of decision history.

    ``record_hash`` covers the record's own content *and* ``previous_hash``,
    so the entries form a chain: altering or removing any earlier record
    invalidates every hash after it. That is what "tamper-evident" means here
    -- it does not stop someone with database access from editing a row, it
    makes the edit detectable by ``AuditLog.verify()``.
    """

    #: Position in the chain, starting at 1.
    sequence: int
    event: AuditEvent
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    investigation_id: Optional[str] = None
    alert_id: Optional[str] = None
    request_id: Optional[str] = None

    action: Optional[ActionType] = None
    target: Optional[str] = None
    risk_tier: Optional[RiskTier] = None

    #: "auto" for policy decisions, otherwise the human's identity.
    actor: str = "auto"
    reason: Optional[str] = None

    #: Verdict and guard state at the moment of the decision.
    verdict: Optional[str] = None
    confidence: Optional[float] = None
    guard_status: Optional[str] = None

    #: Outcome of an EXECUTED / ROLLED_BACK record.
    execution_status: Optional[str] = None

    previous_hash: Optional[str] = None
    record_hash: Optional[str] = None

    def content_for_hash(self) -> dict[str, Any]:
        """The fields the hash covers: everything except the hash itself."""
        data = self.model_dump(mode="json", exclude={"record_hash"})
        return data

    def compute_hash(self) -> str:
        """Hash of this record's content chained onto ``previous_hash``.

        Serialised with sorted keys so the digest depends on the values, not
        on dictionary ordering.
        """
        canonical = json.dumps(self.content_for_hash(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def sealed(self, previous_hash: Optional[str], sequence: int) -> "AuditRecord":
        """Return this record fixed into the chain at `sequence`."""
        linked = self.model_copy(update={"sequence": sequence, "previous_hash": previous_hash})
        return linked.model_copy(update={"record_hash": linked.compute_hash()})
