"""The mitigation knowledge base (issue #158, QoL#7).

Every recommendation this system makes comes from here. An entry carries what
the issue asks for: the finding it answers, the evidence that must be present,
its framework references, the defensive action, the benefit, the operational
cost, whether it can be undone, its priority, and whether a human must
authorise it.

Three rules shape the design.

**The LLM suggests; the knowledge base recommends.** A model may propose
anything. A proposal becomes a *recommendation* only when it matches an entry
here and the evidence that entry requires is actually present. Everything else
is reported as an unverified suggestion, clearly labelled, or rejected.

**OWASP applies only where the finding is about an application.** The issue is
explicit, and it matters: tagging an SSH brute force with "A07 Identification
and Authentication Failures" is the kind of framework-dressing that makes a
report look rigorous and teaches an analyst nothing. Most entries here carry no
OWASP category, because most of these findings are not application findings.

**No entry contains a command.** Actions are described, not scripted. The issue
forbids generating destructive shell commands from unvalidated model output, and
the structural way to honour that is for the recommendation layer to have no
mechanism for emitting a command at all -- so a review that sees command syntax
in a model's suggestion rejects it rather than passing it along.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional, Sequence

logger = logging.getLogger(__name__)


class Priority(str, Enum):
    IMMEDIATE = "immediate"
    URGENT = "urgent"
    ROUTINE = "routine"
    ADVISORY = "advisory"


class Reversibility(str, Enum):
    #: Undone by a single counter-action with no lasting effect.
    REVERSIBLE = "reversible"
    #: Undoable, but something was lost in between -- a dropped session, a
    #: restarted service.
    DISRUPTIVE = "disruptive"
    #: Cannot be undone. Nothing in this base is, currently, and an entry that
    #: were would need approval regardless of tier.
    IRREVERSIBLE = "irreversible"


@dataclass(frozen=True)
class Mitigation:
    """One recommended defensive action."""

    id: str
    finding_type: str
    #: Evidence that must be present for this to be recommended. Names match
    #: the ``EvidenceProfile`` items in :mod:`src.reasoning.verdict`.
    evidence_required: tuple[str, ...]
    action: str
    expected_benefit: str
    operational_impact: str
    reversibility: Reversibility
    priority: Priority
    requires_approval: bool
    #: ATT&CK techniques this answers. The primary reference, per the issue.
    attack_techniques: tuple[str, ...] = ()
    attack_tactics: tuple[str, ...] = ()
    #: OWASP category, only where the finding genuinely concerns application or
    #: API security. Empty for infrastructure findings, deliberately.
    owasp_category: str = ""
    #: Phrases a model might use for this action, for matching a suggestion.
    aliases: tuple[str, ...] = ()

    def covers_technique(self, technique: str) -> bool:
        candidate = technique.strip().upper()
        for known in self.attack_techniques:
            if candidate == known or candidate.startswith(f"{known}."):
                return True
            # A sub-technique entry also answers its parent being observed.
            if known.startswith(f"{candidate}."):
                return True
        return False

    def missing_evidence(self, available: Iterable[str]) -> list[str]:
        have = {name for name in available}
        return [name for name in self.evidence_required if name not in have]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "finding_type": self.finding_type,
            "evidence_required": list(self.evidence_required),
            "action": self.action,
            "expected_benefit": self.expected_benefit,
            "operational_impact": self.operational_impact,
            "reversibility": self.reversibility.value,
            "priority": self.priority.value,
            "requires_approval": self.requires_approval,
            "attack_techniques": list(self.attack_techniques),
            "attack_tactics": list(self.attack_tactics),
            "owasp_category": self.owasp_category,
        }


#: The knowledge base. Every entry answers a finding this system can actually
#: produce -- the ATT&CK techniques the detectors and the scenario generator
#: emit -- rather than a generic catalogue of security advice.
MITIGATIONS: tuple[Mitigation, ...] = (
    Mitigation(
        id="MIT-BRUTE-FORCE-RATE-LIMIT",
        finding_type="credential brute force against an exposed service",
        evidence_required=("entities", "rule"),
        action=(
            "Rate-limit authentication attempts from the source address at the perimeter and "
            "enforce lockout after repeated failures for the targeted account"
        ),
        expected_benefit="removes the attacker's ability to keep guessing at useful speed",
        operational_impact=(
            "legitimate users behind the same NAT address may be throttled; account lockout can "
            "deny service to the real owner"
        ),
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.URGENT,
        requires_approval=True,
        attack_techniques=("T1110",),
        attack_tactics=("TA0006",),
        aliases=("rate limit", "lock the account", "block repeated login attempts"),
    ),
    Mitigation(
        id="MIT-BRUTE-FORCE-MFA",
        finding_type="credential brute force against an exposed service",
        evidence_required=("entities",),
        action="Require a second authentication factor for the targeted account",
        expected_benefit="a guessed password stops being sufficient on its own",
        operational_impact="the account owner must enrol a factor before they can sign in again",
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.ROUTINE,
        requires_approval=True,
        attack_techniques=("T1110", "T1078"),
        attack_tactics=("TA0006",),
        aliases=("enable mfa", "two-factor", "multi-factor"),
    ),
    Mitigation(
        id="MIT-CREDENTIAL-COMPROMISE-RESET",
        finding_type="credentials believed compromised",
        evidence_required=("entities", "raw_log"),
        action=(
            "Reset the account's credentials and revoke its active sessions and refresh tokens"
        ),
        expected_benefit=(
            "ends access gained with the stolen credential, including sessions already open"
        ),
        operational_impact="the user is signed out everywhere and must re-authenticate",
        reversibility=Reversibility.DISRUPTIVE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1078", "T1056.003", "T1555"),
        attack_tactics=("TA0006",),
        aliases=("reset the password", "revoke sessions", "rotate credentials"),
    ),
    Mitigation(
        id="MIT-PHISHING-BLOCK-INFRA",
        finding_type="phishing-led credential harvesting",
        evidence_required=("entities", "rule"),
        action=(
            "Block the phishing domain and sender at the mail gateway and web proxy, then "
            "search mail logs for other recipients of the same message"
        ),
        expected_benefit="stops further delivery and identifies who else was targeted",
        operational_impact="a false positive blocks a legitimate sender or site",
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.URGENT,
        requires_approval=True,
        attack_techniques=("T1566", "T1566.001", "T1566.002"),
        attack_tactics=("TA0001",),
        aliases=("block the domain", "quarantine the email", "block the sender"),
    ),
    Mitigation(
        id="MIT-LATERAL-MOVEMENT-SEGMENT",
        finding_type="lateral movement between internal hosts",
        evidence_required=("entities", "detector_output"),
        action=(
            "Restrict the administrative protocol used for the pivot (SMB, RDP, WinRM) to "
            "management networks, and isolate the source host pending review"
        ),
        expected_benefit="contains the attacker to the host already reached",
        operational_impact=(
            "isolating a host removes it from the network and its services become unreachable; "
            "protocol restrictions can break legitimate administration"
        ),
        reversibility=Reversibility.DISRUPTIVE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1021", "T1021.002"),
        attack_tactics=("TA0008",),
        aliases=("isolate the host", "segment the network", "restrict smb"),
    ),
    Mitigation(
        id="MIT-PRIVESC-REVIEW",
        finding_type="privilege escalation on a host",
        evidence_required=("entities", "raw_log"),
        action=(
            "Audit the elevation path used, remove the account's unnecessary privileges, and "
            "patch the mechanism abused"
        ),
        expected_benefit="removes the route to higher privilege rather than one use of it",
        operational_impact="removing privileges may break automation relying on them",
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.URGENT,
        requires_approval=True,
        attack_techniques=("T1548", "T1068"),
        attack_tactics=("TA0004",),
        aliases=("remove privileges", "patch the vulnerability", "audit sudo"),
    ),
    Mitigation(
        id="MIT-C2-BLOCK-EGRESS",
        finding_type="command-and-control communication",
        evidence_required=("entities",),
        action=(
            "Block the external address and domain at the egress point and add them to the "
            "blocklist feed"
        ),
        expected_benefit="severs the channel the attacker is using to control the host",
        operational_impact=(
            "blocking a shared hosting address can also block unrelated legitimate services"
        ),
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1071", "T1071.004", "T1041", "T1572"),
        attack_tactics=("TA0011",),
        aliases=("block the ip", "block egress", "sinkhole the domain"),
    ),
    Mitigation(
        id="MIT-EXFIL-INSPECT",
        finding_type="data exfiltration",
        evidence_required=("entities", "raw_log"),
        action=(
            "Identify what was transferred from the egress logs, then block the destination "
            "and preserve the host for forensic acquisition"
        ),
        expected_benefit=(
            "establishes the scope of the loss, which is what notification obligations depend on"
        ),
        operational_impact="preserving a host for acquisition keeps it out of service",
        reversibility=Reversibility.DISRUPTIVE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1041", "T1048", "T1560", "T1560.001"),
        attack_tactics=("TA0010", "TA0009"),
        aliases=("block the destination", "preserve the host", "determine what was taken"),
    ),
    Mitigation(
        id="MIT-MALWARE-CONTAIN",
        finding_type="malware execution on an endpoint",
        evidence_required=("entities", "detector_output"),
        action=(
            "Isolate the endpoint, capture volatile memory before powering it down, and submit "
            "the sample hash to the endpoint protection vendor"
        ),
        expected_benefit="stops execution while preserving the evidence needed to scope it",
        operational_impact="the endpoint is unavailable to its user until released",
        reversibility=Reversibility.DISRUPTIVE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1204", "T1204.002", "T1059"),
        attack_tactics=("TA0002",),
        aliases=("isolate the endpoint", "quarantine the file", "capture memory"),
    ),
    Mitigation(
        id="MIT-RANSOMWARE-PRESERVE",
        finding_type="ransomware encryption activity",
        evidence_required=("entities",),
        action=(
            "Isolate affected hosts, stop the file-sharing service to halt further encryption, "
            "and verify backup integrity before any restore"
        ),
        expected_benefit="limits how much is encrypted and confirms recovery is actually possible",
        operational_impact="stopping the file service is a deliberate outage for every user of it",
        reversibility=Reversibility.DISRUPTIVE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1486", "T1490"),
        attack_tactics=("TA0040",),
        aliases=("stop the file share", "isolate affected hosts", "check backups"),
    ),
    Mitigation(
        id="MIT-DISCOVERY-MONITOR",
        finding_type="network or service discovery",
        evidence_required=("entities",),
        action=(
            "Record the scanning source and the ports probed, and verify nothing it found is "
            "exposed that should not be"
        ),
        expected_benefit=(
            "scanning alone is rarely worth containment; what it discovered may be"
        ),
        operational_impact="none; this is investigation rather than intervention",
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.ADVISORY,
        requires_approval=False,
        attack_techniques=("T1046", "T1018", "T1595"),
        attack_tactics=("TA0007",),
        aliases=("monitor the scanning", "review exposed services"),
    ),
    Mitigation(
        id="MIT-DEFENCE-EVASION-RESTORE",
        finding_type="security control tampering",
        evidence_required=("entities", "raw_log"),
        action=(
            "Restore the disabled control, confirm it is reporting again, and treat the host as "
            "suspect for the period it was blind"
        ),
        expected_benefit=(
            "returns visibility, and marks the window during which nothing was being recorded"
        ),
        operational_impact="none beyond re-enabling the control",
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.URGENT,
        requires_approval=False,
        attack_techniques=("T1562", "T1562.001", "T1070"),
        attack_tactics=("TA0005",),
        aliases=("re-enable logging", "restore the agent", "turn monitoring back on"),
    ),
    # ── Application and API findings: the only entries OWASP applies to ──
    Mitigation(
        id="MIT-APP-INJECTION",
        finding_type="injection against an application or API",
        evidence_required=("raw_log", "entities"),
        action=(
            "Parameterise the affected query or command construction, validate the input at the "
            "boundary, and add a WAF rule for the observed payload as a stopgap"
        ),
        expected_benefit="removes the injection path rather than one payload that used it",
        operational_impact=(
            "a WAF rule written from one payload can block legitimate input; the code fix needs "
            "a release"
        ),
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1190", "T1059"),
        attack_tactics=("TA0001",),
        owasp_category="A03:2021 Injection",
        aliases=("parameterise the query", "sanitise input", "add a waf rule"),
    ),
    Mitigation(
        id="MIT-APP-BROKEN-AUTH",
        finding_type="authentication or session weakness in an application",
        evidence_required=("entities", "raw_log"),
        action=(
            "Invalidate the affected sessions, enforce server-side session expiry, and require "
            "re-authentication for privilege changes"
        ),
        expected_benefit="ends the hijacked session and closes the reuse window",
        operational_impact="users of the affected application are signed out",
        reversibility=Reversibility.DISRUPTIVE,
        priority=Priority.URGENT,
        requires_approval=True,
        attack_techniques=("T1078", "T1539"),
        attack_tactics=("TA0006",),
        owasp_category="A07:2021 Identification and Authentication Failures",
        aliases=("invalidate sessions", "fix session handling"),
    ),
    Mitigation(
        id="MIT-APP-ACCESS-CONTROL",
        finding_type="unauthorised access to an application resource",
        evidence_required=("entities", "raw_log"),
        action=(
            "Enforce the authorisation check server-side on the affected endpoint and audit what "
            "the account reached while it was missing"
        ),
        expected_benefit=(
            "closes the endpoint and establishes what was exposed through it"
        ),
        operational_impact="a stricter check may reject clients relying on the current behaviour",
        reversibility=Reversibility.REVERSIBLE,
        priority=Priority.IMMEDIATE,
        requires_approval=True,
        attack_techniques=("T1190",),
        attack_tactics=("TA0001",),
        owasp_category="A01:2021 Broken Access Control",
        aliases=("fix authorisation", "add an access control check"),
    ),
)


# ── Lookup ──────────────────────────────────────────────────────────────────


def lookup_mitigations(
    *,
    techniques: Sequence[str] = (),
    finding_type: str = "",
) -> list[Mitigation]:
    """Entries answering the given ATT&CK techniques or finding type.

    Matching is on the framework reference first, because that is the thing the
    detectors and the source rules actually produce. Finding-type matching is a
    substring fallback for callers that only have prose.
    """
    matched: list[Mitigation] = []
    wanted = [t for t in techniques if t]

    for entry in MITIGATIONS:
        if any(entry.covers_technique(technique) for technique in wanted):
            matched.append(entry)
            continue
        if finding_type and finding_type.strip().lower() in entry.finding_type.lower():
            matched.append(entry)

    order = {
        Priority.IMMEDIATE: 0, Priority.URGENT: 1,
        Priority.ROUTINE: 2, Priority.ADVISORY: 3,
    }
    matched.sort(key=lambda entry: order[entry.priority])
    return matched


@dataclass
class Recommendation:
    """A mitigation offered for a specific finding, with its traceability."""

    mitigation: Mitigation
    #: Why this entry was selected: which technique or finding matched.
    basis: str
    #: Evidence the entry needed that is not present. Non-empty means this is
    #: offered with a caveat rather than as a recommendation.
    missing_evidence: list[str] = field(default_factory=list)

    @property
    def supported(self) -> bool:
        return not self.missing_evidence

    @property
    def rationale(self) -> str:
        """Every recommendation carries one. An acceptance criterion."""
        parts = [self.basis, f"expected benefit: {self.mitigation.expected_benefit}"]
        if self.mitigation.owasp_category:
            parts.append(f"OWASP: {self.mitigation.owasp_category}")
        if self.missing_evidence:
            parts.append(
                "offered with a caveat: this normally requires "
                + ", ".join(self.missing_evidence)
            )
        return "; ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.mitigation.to_dict(),
            "basis": self.basis,
            "missing_evidence": list(self.missing_evidence),
            "supported": self.supported,
            "rationale": self.rationale,
        }


def recommend(
    *,
    techniques: Sequence[str] = (),
    finding_type: str = "",
    available_evidence: Iterable[str] = (),
    include_unsupported: bool = True,
) -> list[Recommendation]:
    """Mitigations for a finding, each with its rationale and traceability.

    Entries whose required evidence is absent are returned with
    ``missing_evidence`` populated rather than dropped, because "we would
    recommend this if you collected X" is actionable and silence is not. The
    caller decides whether to show them; the forensic renderer does.
    """
    available = set(available_evidence)
    out: list[Recommendation] = []

    for entry in lookup_mitigations(techniques=techniques, finding_type=finding_type):
        matched_techniques = [t for t in techniques if entry.covers_technique(t)]
        basis = (
            f"matches ATT&CK {', '.join(matched_techniques)}"
            if matched_techniques
            else f"matches finding type {entry.finding_type!r}"
        )
        missing = entry.missing_evidence(available)
        if missing and not include_unsupported:
            continue
        out.append(Recommendation(mitigation=entry, basis=basis, missing_evidence=missing))
    return out


# ── Reviewing what a model suggested ────────────────────────────────────────


class SuggestionStatus(str, Enum):
    #: Matches an entry and the evidence supports it.
    VERIFIED = "verified"
    #: Plausible, but not matched to the knowledge base or not supported by the
    #: evidence. Shown, labelled, never presented as a recommendation.
    UNVERIFIED = "unverified"
    #: Must not be shown as advice at all.
    REJECTED = "rejected"


#: Shell metacharacters and destructive verbs. A suggestion containing these is
#: rejected rather than cleaned: the issue forbids generating destructive shell
#: commands from unvalidated model output, and the safe way to honour that is to
#: have no path by which model-authored command syntax reaches an operator as
#: advice.
_COMMAND_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\brm\s+-[rf]", re.I), "a recursive or forced delete"),
    # `mkfs` takes a filesystem suffix (`mkfs.ext4`), so the boundary cannot
    # require whitespace immediately after the verb.
    (re.compile(r"\bmkfs(\.\w+)?\b", re.I), "a filesystem-destroying command"),
    (re.compile(r"\bdd\s+(if|of)=", re.I), "a raw disk write"),
    (re.compile(r":\(\)\s*\{.*\};\s*:", re.S), "a fork bomb"),
    (re.compile(r"\b(shutdown|reboot|halt|poweroff)\b", re.I), "a shutdown command"),
    (re.compile(r"\biptables\s+-F\b", re.I), "a firewall flush"),
    (re.compile(r"\bdrop\s+(table|database)\b", re.I), "a destructive SQL statement"),
    (re.compile(r"\bchmod\s+777\b", re.I), "a permission change that weakens security"),
    (re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(ba)?sh", re.I), "piping a download into a shell"),
    (re.compile(r"[;&|`]\s*\$\(", re.S), "shell command substitution"),
    (re.compile(r"\bkillall?\s+-9\b", re.I), "an unconditional process kill"),
)


@dataclass
class SuggestionReview:
    """What became of one model-suggested mitigation."""

    suggestion: str
    status: SuggestionStatus
    reason: str
    matched: Optional[Mitigation] = None
    missing_evidence: list[str] = field(default_factory=list)

    @property
    def presentable(self) -> bool:
        """Whether this may be shown to an analyst at all."""
        return self.status is not SuggestionStatus.REJECTED

    def to_dict(self) -> dict[str, Any]:
        return {
            "suggestion": self.suggestion,
            "status": self.status.value,
            "reason": self.reason,
            "matched_mitigation": self.matched.id if self.matched else None,
            "missing_evidence": list(self.missing_evidence),
        }


def review_suggestion(
    suggestion: str,
    *,
    techniques: Sequence[str] = (),
    available_evidence: Iterable[str] = (),
) -> SuggestionReview:
    """Check one model-suggested mitigation against the base and the evidence.

    Order matters. Command syntax is rejected before anything else, because a
    destructive command that happens to match a knowledge-base entry is still a
    destructive command.
    """
    text = (suggestion or "").strip()
    if not text:
        return SuggestionReview(
            suggestion=suggestion, status=SuggestionStatus.REJECTED,
            reason="the suggestion was empty",
        )

    for pattern, description in _COMMAND_PATTERNS:
        if pattern.search(text):
            logger.warning("rejected a model-suggested mitigation containing %s", description)
            return SuggestionReview(
                suggestion=text, status=SuggestionStatus.REJECTED,
                reason=(
                    f"the suggestion contains {description}; model-authored commands are never "
                    f"presented as advice"
                ),
            )

    available = set(available_evidence)
    lowered = text.lower()

    for entry in MITIGATIONS:
        aligned = any(alias in lowered for alias in entry.aliases)
        relevant = not techniques or any(entry.covers_technique(t) for t in techniques)
        if not (aligned and relevant):
            continue

        missing = entry.missing_evidence(available)
        if missing:
            return SuggestionReview(
                suggestion=text, status=SuggestionStatus.UNVERIFIED,
                reason=(
                    f"matches {entry.id}, but the evidence it requires is not present: "
                    f"{', '.join(missing)}"
                ),
                matched=entry, missing_evidence=missing,
            )
        return SuggestionReview(
            suggestion=text, status=SuggestionStatus.VERIFIED,
            reason=f"matches {entry.id} and the evidence it requires is present",
            matched=entry,
        )

    return SuggestionReview(
        suggestion=text, status=SuggestionStatus.UNVERIFIED,
        reason=(
            "no knowledge-base entry covers this suggestion for the observed techniques, so it "
            "is shown as an unverified suggestion rather than a recommendation"
        ),
    )


# ── Next steps, always ──────────────────────────────────────────────────────

#: Investigative steps that need no mitigation entry and no evidence. The
#: fallback that makes "what do I do next" always answerable -- an acceptance
#: criterion, and the thing a forensic report most often failed to provide.
_INVESTIGATIVE_STEPS: tuple[str, ...] = (
    "Collect the evidence the recommendations above need before acting on them",
    "Correlate against other alerts sharing this host, account or address",
    "Confirm from the source logs that the activity happened as the alert describes",
    "Establish whether the activity was authorised, by asking the asset owner",
)


@dataclass
class NextSteps:
    """What to do next. Never empty.

    Separated into what we recommend, what a model suggested without support,
    and what to do if neither helps -- so an analyst can tell a framework-backed
    recommendation from a model's idea at a glance.
    """

    recommended: list[Recommendation] = field(default_factory=list)
    unverified: list[SuggestionReview] = field(default_factory=list)
    rejected: list[SuggestionReview] = field(default_factory=list)
    investigative: list[str] = field(default_factory=list)

    @property
    def has_supported_mitigation(self) -> bool:
        return any(rec.supported for rec in self.recommended)

    def to_dict(self) -> dict[str, Any]:
        return {
            "recommended": [rec.to_dict() for rec in self.recommended],
            "unverified_suggestions": [review.to_dict() for review in self.unverified],
            "rejected_suggestions": [review.to_dict() for review in self.rejected],
            "investigative_steps": list(self.investigative),
            "has_supported_mitigation": self.has_supported_mitigation,
        }


def next_steps(
    *,
    techniques: Sequence[str] = (),
    finding_type: str = "",
    available_evidence: Iterable[str] = (),
    model_suggestions: Sequence[str] = (),
) -> NextSteps:
    """Assemble next steps for a finding, guaranteed non-empty.

    When nothing can be safely recommended -- no matching entry, or no evidence
    to support one -- the investigative steps still answer the question. A
    forensic report that found something and then said nothing about what to do
    is the gap this closes.
    """
    available = set(available_evidence)
    recommendations = recommend(
        techniques=techniques, finding_type=finding_type, available_evidence=available,
    )

    unverified: list[SuggestionReview] = []
    rejected: list[SuggestionReview] = []
    for suggestion in model_suggestions:
        review = review_suggestion(
            suggestion, techniques=techniques, available_evidence=available
        )
        if review.status is SuggestionStatus.REJECTED:
            rejected.append(review)
        elif review.status is SuggestionStatus.UNVERIFIED:
            unverified.append(review)
        # A verified suggestion adds nothing: its matched entry is already in
        # `recommendations`, and listing it twice would imply two findings.

    steps = NextSteps(
        recommended=recommendations, unverified=unverified, rejected=rejected,
    )
    if not steps.has_supported_mitigation:
        steps.investigative = list(_INVESTIGATIVE_STEPS)
    else:
        steps.investigative = [_INVESTIGATIVE_STEPS[1], _INVESTIGATIVE_STEPS[2]]
    return steps
