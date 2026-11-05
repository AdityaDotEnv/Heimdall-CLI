"""Severity-driven blue-team workflow (issue #160, QoL#9).

Not every alert deserves the same treatment. A critical alert warrants
prominent notification, prioritised investigation, evidence collection and
mitigation recommendations; a low-severity one warrants being recorded. Running
the full machinery on everything is how a SOC ends up ignoring the tool --
which is the failure this tiering exists to avoid, and the reason the issue asks
for "no unnecessary response automation" at the bottom tiers.

==========  ====================================================================
Severity    What happens
==========  ====================================================================
critical    immediate notification, prioritised investigation, forensic
            collection where configured, mitigation recommendations, framework
            mapping, operator approval for any action
high        prominent notification, investigation and enrichment, mitigation
            suggestions, operator approval for any action
medium      normal investigation and explanation; recommendations on request
low         recorded and monitored; no response workflow at all
==========  ====================================================================

Two things are deliberately *not* configurable.

**The disruptive verbs always need a human.** Host isolation, address blocking
and account disabling are ``requires_approval`` in the playbook, and no
execution mode can auto-run them. ``ExecutionMode.POLICY`` widens what policy
may run; it does not widen that.

**Nothing executes outside the playbook.** A model may propose anything; a
proposal becomes a prepared action only if the verb is registered and the
target validates. Everything else is recorded as a refusal with its reason.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Optional, Sequence

from src.models.response_action import ActionType, RiskTier
from src.response.playbook import (
    NEVER_AUTOMATIC,
    ExecutionMode,
    PlaybookAction,
    lookup_action,
    validate_target,
)

logger = logging.getLogger(__name__)


class WorkflowTier(str, Enum):
    """How much of the blue-team workflow an alert gets."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def runs_response_workflow(self) -> bool:
        """Whether containment is proposed at all at this tier."""
        return self in (WorkflowTier.CRITICAL, WorkflowTier.HIGH)


#: Alert severity to workflow tier. `info` joins `low`: recorded, not worked.
_SEVERITY_TIERS: dict[str, WorkflowTier] = {
    "critical": WorkflowTier.CRITICAL,
    "high": WorkflowTier.HIGH,
    "medium": WorkflowTier.MEDIUM,
    "low": WorkflowTier.LOW,
    "info": WorkflowTier.LOW,
}


@dataclass(frozen=True)
class TierPolicy:
    """What a tier does. Data, so the table above is checkable."""

    tier: WorkflowTier
    notify: bool
    notify_prominently: bool
    prioritise_investigation: bool
    collect_forensics: bool
    recommend_mitigations: bool
    #: Whether mitigations are offered unprompted, or only when asked.
    mitigations_on_request_only: bool
    propose_containment: bool
    description: str


TIER_POLICIES: dict[WorkflowTier, TierPolicy] = {
    WorkflowTier.CRITICAL: TierPolicy(
        tier=WorkflowTier.CRITICAL,
        notify=True, notify_prominently=True, prioritise_investigation=True,
        collect_forensics=True, recommend_mitigations=True,
        mitigations_on_request_only=False, propose_containment=True,
        description=(
            "immediate prominent notification, prioritised investigation, forensic collection "
            "where configured, mitigation recommendations with framework mapping, and operator "
            "approval for any action"
        ),
    ),
    WorkflowTier.HIGH: TierPolicy(
        tier=WorkflowTier.HIGH,
        notify=True, notify_prominently=True, prioritise_investigation=False,
        collect_forensics=False, recommend_mitigations=True,
        mitigations_on_request_only=False, propose_containment=True,
        description=(
            "prominent notification, investigation and evidence enrichment, mitigation "
            "suggestions, and operator approval for any action"
        ),
    ),
    WorkflowTier.MEDIUM: TierPolicy(
        tier=WorkflowTier.MEDIUM,
        notify=True, notify_prominently=False, prioritise_investigation=False,
        collect_forensics=False, recommend_mitigations=True,
        mitigations_on_request_only=True, propose_containment=False,
        description="normal investigation and explanation; recommendations available on request",
    ),
    WorkflowTier.LOW: TierPolicy(
        tier=WorkflowTier.LOW,
        notify=False, notify_prominently=False, prioritise_investigation=False,
        collect_forensics=False, recommend_mitigations=False,
        mitigations_on_request_only=True, propose_containment=False,
        description="recorded and monitored; no response workflow",
    ),
}


def tier_for(severity: Any) -> WorkflowTier:
    """The workflow tier for an alert severity.

    An unrecognised severity falls to MEDIUM rather than to either extreme:
    treating an unknown as critical floods the queue, and treating it as low
    hides it.
    """
    value = str(getattr(severity, "value", severity) or "").strip().lower()
    return _SEVERITY_TIERS.get(value, WorkflowTier.MEDIUM)


def policy_for(severity: Any) -> TierPolicy:
    return TIER_POLICIES[tier_for(severity)]


# ── The recommendation schema the issue specifies ───────────────────────────


class ExecutionStatus(str, Enum):
    PROPOSED = "proposed"
    #: Validated and ready, waiting for a decision. Nothing has happened.
    PREPARED = "prepared"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"
    #: Prepared and shown, deliberately not run.
    DRY_RUN = "dry_run"
    #: Refused before preparation: not in the playbook, or a bad target.
    REFUSED = "refused"


@dataclass
class ResponseRecommendation:
    """One proposed defensive action, with everything the issue requires.

    Carries its own provenance -- which model proposed it, what evidence
    supports it, which framework reference justifies it -- because a
    recommendation an operator cannot trace is one they cannot reasonably
    approve.
    """

    alert_id: str
    severity: str
    finding: str
    suggested_action: str
    #: Evidence this rests on, by name. Matches the EvidenceProfile items in
    #: src.reasoning.verdict, so a reader can go and look.
    evidence_refs: list[str] = field(default_factory=list)
    framework_reference: str = ""
    expected_benefit: str = ""
    operational_risk: str = ""
    reversibility: str = ""
    approval_required: bool = True
    execution_status: ExecutionStatus = ExecutionStatus.PROPOSED
    #: Which model proposed it, where a model did. Empty for a knowledge-base
    #: recommendation, which is the honest distinction.
    proposed_by: str = ""
    #: The executable verb and target, when this maps to one.
    action: Optional[ActionType] = None
    target: str = ""
    risk_tier: Optional[RiskTier] = None
    refusal_reason: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def executable(self) -> bool:
        return self.action is not None and self.execution_status is not ExecutionStatus.REFUSED

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "severity": self.severity,
            "finding": self.finding,
            "evidence_refs": list(self.evidence_refs),
            "suggested_action": self.suggested_action,
            "framework_reference": self.framework_reference,
            "expected_benefit": self.expected_benefit,
            "operational_risk": self.operational_risk,
            "reversibility": self.reversibility,
            "approval_required": self.approval_required,
            "execution_status": self.execution_status.value,
            "proposed_by": self.proposed_by,
            "action": self.action.value if self.action else None,
            "target": self.target,
            "risk_tier": self.risk_tier.value if self.risk_tier else None,
            "refusal_reason": self.refusal_reason,
            "executable": self.executable,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class WorkflowPlan:
    """What the workflow will do for one alert, before it does any of it."""

    alert_id: str
    severity: str
    tier: WorkflowTier
    policy: TierPolicy
    mode: ExecutionMode
    recommendations: list[ResponseRecommendation] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def executable(self) -> list[ResponseRecommendation]:
        return [rec for rec in self.recommendations if rec.executable]

    @property
    def refused(self) -> list[ResponseRecommendation]:
        return [
            rec for rec in self.recommendations
            if rec.execution_status is ExecutionStatus.REFUSED
        ]

    @property
    def requires_operator(self) -> bool:
        return any(rec.approval_required for rec in self.executable)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "severity": self.severity,
            "tier": self.tier.value,
            "policy": {
                "description": self.policy.description,
                "notify": self.policy.notify,
                "notify_prominently": self.policy.notify_prominently,
                "prioritise_investigation": self.policy.prioritise_investigation,
                "collect_forensics": self.policy.collect_forensics,
                "recommend_mitigations": self.policy.recommend_mitigations,
                "propose_containment": self.policy.propose_containment,
            },
            "mode": self.mode.value,
            "requires_operator": self.requires_operator,
            "recommendations": [rec.to_dict() for rec in self.recommendations],
            "notes": list(self.notes),
        }


# ── Building the plan ───────────────────────────────────────────────────────


def plan_response(
    *,
    alert: Any,
    verdict: Any = None,
    techniques: Sequence[str] = (),
    available_evidence: Iterable[str] = (),
    model_suggestions: Sequence[tuple[str, ActionType, str]] = (),
    proposed_by: str = "",
    mode: ExecutionMode = ExecutionMode.APPROVAL_REQUIRED,
    on_request: bool = False,
) -> WorkflowPlan:
    """Decide what to do about one alert, without doing any of it.

    `model_suggestions` are ``(text, action, target)`` triples a model proposed.
    Each is checked against the playbook and validated; a verb that is not
    registered or a target that does not validate is recorded as a refusal with
    its reason rather than dropped, so an operator can see that something was
    proposed and declined.

    `on_request` lets a medium-severity alert produce recommendations when an
    analyst asks for them, which is what that tier's policy says.
    """
    severity = str(getattr(getattr(alert, "severity", None), "value", None)
                   or _get(alert, "severity") or "")
    alert_id = str(_get(alert, "id") or "")
    tier = tier_for(severity)
    policy = TIER_POLICIES[tier]

    plan = WorkflowPlan(
        alert_id=alert_id, severity=severity, tier=tier, policy=policy, mode=mode,
    )
    plan.notes.append(f"{tier.value} severity: {policy.description}")

    if not policy.recommend_mitigations:
        # The bottom tier deliberately produces nothing. Recording it and
        # moving on is the behaviour the issue asks for.
        plan.notes.append(
            "no mitigations are generated at this tier; the alert is recorded and monitored"
        )
        return plan

    if policy.mitigations_on_request_only and not on_request:
        plan.notes.append(
            "recommendations are available at this tier on request; none generated unprompted"
        )
        return plan

    from src.mitigation import next_steps

    evidence = list(available_evidence)
    steps = next_steps(
        techniques=techniques,
        available_evidence=evidence,
        model_suggestions=[text for text, _a, _t in model_suggestions],
    )

    for recommendation in steps.recommended:
        entry = recommendation.mitigation
        plan.recommendations.append(
            ResponseRecommendation(
                alert_id=alert_id, severity=severity,
                finding=entry.finding_type,
                suggested_action=entry.action,
                evidence_refs=[
                    name for name in entry.evidence_required if name in set(evidence)
                ],
                framework_reference=_framework_reference(entry),
                expected_benefit=entry.expected_benefit,
                operational_risk=entry.operational_impact,
                reversibility=entry.reversibility.value,
                approval_required=entry.requires_approval,
                execution_status=(
                    ExecutionStatus.PROPOSED if recommendation.supported
                    else ExecutionStatus.REFUSED
                ),
                refusal_reason=(
                    "" if recommendation.supported
                    else "required evidence is absent: " + ", ".join(recommendation.missing_evidence)
                ),
                proposed_by="",  # knowledge base, not a model
            )
        )

    # Model-proposed executable actions, each checked against the playbook.
    for text, action, target in model_suggestions:
        plan.recommendations.append(
            _prepare_model_action(
                alert_id=alert_id, severity=severity, text=text, action=action,
                target=target, proposed_by=proposed_by, policy=policy, mode=mode,
                evidence=evidence,
            )
        )

    for review in steps.rejected:
        plan.notes.append(f"a model suggestion was rejected: {review.reason}")

    if not policy.propose_containment:
        for recommendation in plan.recommendations:
            if recommendation.action is not None:
                recommendation.execution_status = ExecutionStatus.REFUSED
                recommendation.refusal_reason = (
                    f"containment is not proposed at {tier.value} severity"
                )
        plan.notes.append(
            f"containment is not proposed at {tier.value} severity; advice only"
        )

    return plan


def _prepare_model_action(
    *,
    alert_id: str,
    severity: str,
    text: str,
    action: ActionType,
    target: str,
    proposed_by: str,
    policy: TierPolicy,
    mode: ExecutionMode,
    evidence: list[str],
) -> ResponseRecommendation:
    """Turn one model-proposed action into a recommendation, or a refusal."""
    entry = lookup_action(action)
    base = ResponseRecommendation(
        alert_id=alert_id, severity=severity,
        finding=f"model-proposed action for this alert",
        suggested_action=text or f"{getattr(action, 'value', action)} {target}",
        evidence_refs=list(evidence),
        proposed_by=proposed_by or "unnamed model",
        action=action if entry else None,
        target=target,
    )

    if entry is None:
        base.execution_status = ExecutionStatus.REFUSED
        base.refusal_reason = (
            f"{getattr(action, 'value', action)!r} is not in the response playbook, so it "
            f"cannot be executed"
        )
        base.approval_required = True
        return base

    validation = validate_target(entry, target)
    base.framework_reference = ""
    base.expected_benefit = entry.expected_effect
    base.operational_risk = entry.operational_risk
    base.reversibility = "reversible" if entry.reversible else "irreversible"
    base.risk_tier = entry.risk_tier
    # A disruptive verb always needs a human, whatever the mode says.
    base.approval_required = entry.requires_approval or entry.action in NEVER_AUTOMATIC

    if not validation.valid:
        base.execution_status = ExecutionStatus.REFUSED
        base.refusal_reason = "; ".join(validation.problems)
        return base

    if mode is ExecutionMode.DRY_RUN:
        base.execution_status = ExecutionStatus.DRY_RUN
        return base

    base.execution_status = (
        ExecutionStatus.AWAITING_APPROVAL if base.approval_required
        else ExecutionStatus.PREPARED
    )
    return base


def _framework_reference(entry: Any) -> str:
    """ATT&CK first, OWASP where the entry carries one."""
    parts: list[str] = []
    techniques = getattr(entry, "attack_techniques", ()) or ()
    if techniques:
        parts.append("ATT&CK " + ", ".join(techniques))
    owasp = getattr(entry, "owasp_category", "")
    if owasp:
        parts.append(f"OWASP {owasp}")
    return "; ".join(parts)


def _get(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)
