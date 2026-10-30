"""Turning a verdict into proposed containment (issue #116, TG#1).

This module decides *what to propose*, never what to run. Execution is gated
separately (issue #117), and the split matters: a recommendation is evidence
for a human to weigh, so it has to carry its own justification rather than
arriving as a bare instruction.

Three rules shape the mapping:

**Only ``escalate`` proposes containment.** ``monitor`` means "keep watching",
and a system that contains things it is merely monitoring will be turned off
by its operators within a week.

**Targets come from the alert, not the model.** The LLM's prose is not a
source of IP addresses. Every target here is read from a structured alert
field, so a prompt-injected "block 10.0.0.1" has nothing to attach to.

**Doubt escalates to a human, it does not suppress the action.** A
low-confidence or guard-flagged verdict still proposes containment -- it just
marks it as requiring approval even when the tier is LOW. Failing safe means
asking, not silently doing nothing about a possible intrusion.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from src.models.response_action import (
    ActionType,
    RecommendedAction,
    RiskTier,
)
from src.response.actions import risk_tier_for

logger = logging.getLogger(__name__)

#: Below this, a verdict is treated as uncertain and always routed to a human.
LOW_CONFIDENCE_THRESHOLD = 0.6

#: ATT&CK tactics whose presence justifies cutting the host off the network
#: rather than only blocking an address. These are the stages where the
#: attacker already has a foothold, so blocking an IP alone does not contain it.
_HOST_CONTAINMENT_TACTICS: frozenset[str] = frozenset({
    "TA0008",  # Lateral Movement
    "TA0010",  # Exfiltration
    "TA0011",  # Command and Control
    "TA0040",  # Impact
})

#: Tactics that indicate credential abuse, where the account is the thing to
#: contain. Blocking an IP does not stop a stolen credential used elsewhere.
_ACCOUNT_CONTAINMENT_TACTICS: frozenset[str] = frozenset({
    "TA0006",  # Credential Access
    "TA0004",  # Privilege Escalation
    "TA0001",  # Initial Access (phishing-led credential compromise)
})


def recommend_actions(
    alert: dict[str, Any],
    decision: Any,
    *,
    campaign_severity: Optional[str] = None,
    guard_flagged: bool = False,
) -> list[RecommendedAction]:
    """Propose containment for one triaged alert.

    `decision` is a ``TriageDecision`` (or anything exposing ``final_verdict``,
    ``confidence`` and ``needs_review``). Returns an empty list when nothing
    should be contained -- the common and correct outcome.
    """
    verdict = _verdict_value(decision)
    if verdict != "escalate":
        logger.debug("no containment proposed: verdict=%s", verdict)
        return []

    confidence = float(getattr(decision, "confidence", 0.0) or 0.0)
    needs_review = bool(getattr(decision, "needs_review", False)) or guard_flagged

    approval_reasons: list[str] = []
    if confidence < LOW_CONFIDENCE_THRESHOLD:
        approval_reasons.append(f"verdict confidence {confidence:.0%} is below {LOW_CONFIDENCE_THRESHOLD:.0%}")
    if needs_review:
        approval_reasons.append("verdict was flagged for review by the hallucination guard or decision policy")

    tactics = {str(t).upper() for t in (alert.get("mitre_tactics") or [])}
    techniques = [str(t) for t in (alert.get("mitre_techniques") or [])]
    severity = (campaign_severity or alert.get("severity") or "").lower()

    recommendations: list[RecommendedAction] = []

    # -- block the external source ---------------------------------------
    source_ip = alert.get("source_ip")
    if source_ip:
        recommendations.append(
            _build(
                ActionType.BLOCK_IP, str(source_ip),
                rationale=(
                    f"{source_ip} is the source of an alert triaged as escalate"
                    + (f" ({alert['rule_description']})" if alert.get("rule_description") else "")
                ),
                techniques=techniques,
                approval_reasons=approval_reasons,
            )
        )

    # -- isolate the host, when the attacker is already inside -------------
    host = alert.get("agent_name") or alert.get("agent_id")
    if host and (tactics & _HOST_CONTAINMENT_TACTICS or severity == "critical"):
        matched = sorted(tactics & _HOST_CONTAINMENT_TACTICS)
        recommendations.append(
            _build(
                ActionType.ISOLATE_HOST, str(host),
                rationale=(
                    f"{host} shows post-compromise activity ({', '.join(matched)})"
                    if matched
                    else f"{host} is the subject of a critical-severity escalation"
                ),
                techniques=techniques,
                approval_reasons=approval_reasons,
            )
        )

    # -- disable the account, when a credential is implicated --------------
    user = alert.get("user")
    if user and tactics & _ACCOUNT_CONTAINMENT_TACTICS:
        matched = sorted(tactics & _ACCOUNT_CONTAINMENT_TACTICS)
        recommendations.append(
            _build(
                ActionType.DISABLE_ACCOUNT, str(user),
                rationale=f"credentials for {user} are implicated ({', '.join(matched)})",
                techniques=techniques,
                approval_reasons=approval_reasons,
            )
        )

    logger.info(
        "recommended %d action(s) for alert %s (verdict=%s confidence=%.2f needs_review=%s)",
        len(recommendations), alert.get("id"), verdict, confidence, needs_review,
    )
    return recommendations


def _build(
    action: ActionType,
    target: str,
    *,
    rationale: str,
    techniques: list[str],
    approval_reasons: list[str],
) -> RecommendedAction:
    tier = risk_tier_for(action, target)
    return RecommendedAction(
        action=action,
        target=target,
        risk_tier=tier,
        rationale=rationale,
        mitre_refs=techniques,
        # HIGH tier always requires approval (enforced in the model itself);
        # a LOW-tier action inherits the requirement when the verdict is shaky.
        requires_approval=tier is RiskTier.HIGH or bool(approval_reasons),
        approval_reasons=list(approval_reasons),
    )


def _verdict_value(decision: Any) -> str:
    verdict = getattr(decision, "final_verdict", None)
    if verdict is None:
        verdict = getattr(decision, "verdict", None)
    return str(getattr(verdict, "value", verdict) or "").lower()
