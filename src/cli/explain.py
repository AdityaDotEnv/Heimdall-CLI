"""Natural-language explanation of one alert (issue #154, QoL#3).

``explain <alertID>`` answers "what is this and what do I do about it" without
launching a full investigation. It reuses the reasoning service the
investigation workflow already uses -- there is no second LLM path here -- and
prefers an explanation a previous ``investigate`` already produced over paying
for another inference.

The organising idea is **provenance per statement**. An explanation that mixes
"the rule that fired was 5503" with "the attacker is likely established on this
host" reads as one body of fact, and the second sentence is a model's opinion.
So every line carries an :class:`Origin`, and the renderer groups by it. An
analyst can see at a glance which parts survive the model being wrong.

What this deliberately does not do: run forensics, run containment, or invent a
verdict when nothing assessed the alert. An unassessed alert is reported as
``inconclusive`` with the reason, which is more useful than a guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, Sequence


class Origin(str, Enum):
    """Where a statement came from. The whole point of the format."""

    #: Read directly from the alert or the raw event. True regardless of any model.
    OBSERVED = "observed"
    #: Computed by a detector or a rule from observed data. Deterministic, but
    #: a model's output rather than a fact about the world.
    DERIVED = "derived"
    #: A language model's judgement. May be wrong.
    INFERRED = "inferred"


#: How each verdict category should be read. Printed with the verdict, because
#: "suspicious" means different things to different analysts.
VERDICT_MEANING: dict[str, str] = {
    "malicious": "the evidence supports treating this as a real attack",
    "suspicious": "this warrants a look, but the evidence is not conclusive",
    "benign": "assessed as expected behaviour or a false alarm",
    "inconclusive": "not enough was established to take a position",
}

#: What a severity bucket means operationally. Severity is assigned by the
#: source's rule, so it is observed -- not a judgement Heimdall made.
SEVERITY_MEANING: dict[str, str] = {
    "critical": "the source rated this at the top of its scale; treat as an incident until ruled out",
    "high": "the source considers this strongly indicative; investigate promptly",
    "medium": "worth attention, commonly also produced by legitimate activity",
    "low": "informational; usually only meaningful alongside other events",
    "info": "recorded for context, not as a finding",
}

#: Confidence below this makes an escalate verdict "suspicious" rather than
#: "malicious". Matches LOW_CONFIDENCE_THRESHOLD in the response layer, so the
#: explanation and the containment policy draw the line in the same place.
MALICIOUS_CONFIDENCE_FLOOR = 0.6


@dataclass(frozen=True)
class Statement:
    """One line of the explanation, with where it came from."""

    text: str
    origin: Origin
    #: Optional short attribution, e.g. "lstm_nslkdd v1" or "phi4-mini".
    source: str = ""

    def rendered(self) -> str:
        return f"{self.text}" + (f" [{self.source}]" if self.source else "")


@dataclass
class AlertExplanation:
    """The full explanation, assembled from whatever evidence exists."""

    alert_id: str
    #: Where the body of this explanation came from, for the header.
    provenance: str
    what_happened: list[Statement] = field(default_factory=list)
    why_flagged: list[Statement] = field(default_factory=list)
    evidence: list[Statement] = field(default_factory=list)
    severity: str = ""
    severity_meaning: str = ""
    verdict: str = "inconclusive"
    verdict_basis: list[Statement] = field(default_factory=list)
    next_steps: list[Statement] = field(default_factory=list)
    #: Things the reader must know to read the rest correctly.
    caveats: list[str] = field(default_factory=list)
    model: Optional[str] = None
    confidence: Optional[float] = None

    @property
    def verdict_meaning(self) -> str:
        return VERDICT_MEANING.get(self.verdict, "")

    @property
    def is_assessed(self) -> bool:
        """Whether anything actually took a position on this alert."""
        return self.verdict != "inconclusive"

    def statements(self) -> list[Statement]:
        return [
            *self.what_happened, *self.why_flagged, *self.evidence,
            *self.verdict_basis, *self.next_steps,
        ]

    def by_origin(self, origin: Origin) -> list[Statement]:
        return [s for s in self.statements() if s.origin is origin]

    def to_dict(self) -> dict[str, Any]:
        def dump(items: Sequence[Statement]) -> list[dict[str, str]]:
            return [{"text": s.text, "origin": s.origin.value, "source": s.source} for s in items]

        return {
            "alert_id": self.alert_id,
            "provenance": self.provenance,
            "verdict": self.verdict,
            "verdict_meaning": self.verdict_meaning,
            "severity": self.severity,
            "severity_meaning": self.severity_meaning,
            "model": self.model,
            "confidence": self.confidence,
            "what_happened": dump(self.what_happened),
            "why_flagged": dump(self.why_flagged),
            "evidence": dump(self.evidence),
            "verdict_basis": dump(self.verdict_basis),
            "next_steps": dump(self.next_steps),
            "caveats": list(self.caveats),
        }


# ── Building ────────────────────────────────────────────────────────────────


def build_explanation(
    alert: Any,
    *,
    triage: Any = None,
    detection: Any = None,
    classification: Any = None,
    provenance: str = "evidence only",
) -> AlertExplanation:
    """Assemble an explanation from whatever is available.

    Pure: every input is already fetched or computed by the caller, so this
    does no I/O and no inference of its own. That makes the format testable
    against each combination of present and absent evidence, which matters
    because the absent combinations are the ones that used to produce an empty
    panel.

    `triage` is a ``TriageResult`` or ``TriageDecision`` (anything exposing a
    verdict and confidence). `detection` is a ``DetectionResult``-shaped object
    or its dict form. Any of them may be None.
    """
    explanation = AlertExplanation(alert_id=str(_attr(alert, "id") or ""), provenance=provenance)

    _describe_event(explanation, alert)
    _describe_trigger(explanation, alert)
    _describe_severity(explanation, alert)
    _describe_detection(explanation, detection, classification)
    _describe_verdict(explanation, triage)
    _describe_next_steps(explanation, alert, triage)
    _add_caveats(explanation, triage, detection)
    return explanation


def _describe_event(explanation: AlertExplanation, alert: Any) -> None:
    """What happened, strictly from observed fields."""
    host = _attr(alert, "agent_name") or _attr(alert, "agent_id")
    user = _attr(alert, "user")
    source_ip = _attr(alert, "source_ip")
    dest_ip = _attr(alert, "dest_ip")
    ts = _attr(alert, "ts")
    description = _attr(alert, "rule_description")

    if description:
        explanation.what_happened.append(Statement(str(description), Origin.OBSERVED))
    if ts is not None:
        explanation.what_happened.append(
            Statement(f"Occurred at {_iso(ts)}", Origin.OBSERVED)
        )
    where: list[str] = []
    if host:
        where.append(f"on host {host}")
    if user:
        where.append(f"involving account {user}")
    if source_ip:
        where.append(f"from {source_ip}")
    if dest_ip:
        where.append(f"to {dest_ip}")
    if where:
        explanation.what_happened.append(Statement("Seen " + " ".join(where), Origin.OBSERVED))

    if not explanation.what_happened:
        explanation.what_happened.append(
            Statement(
                "The alert carries no description, timestamp or host, so there is nothing "
                "observed to describe.",
                Origin.OBSERVED,
            )
        )


def _describe_trigger(explanation: AlertExplanation, alert: Any) -> None:
    """Why it was flagged: the rule, which is a fact about the source."""
    rule_id = _attr(alert, "rule_id")
    source = _attr(alert, "source")
    level = _attr(alert, "severity_raw")

    if rule_id:
        detail = f"Rule {rule_id} fired"
        if source:
            detail += f" in {source}"
        if level is not None:
            detail += f", at level {level}"
        explanation.why_flagged.append(Statement(detail, Origin.OBSERVED))
    elif source:
        explanation.why_flagged.append(
            Statement(f"Reported by {source} without a rule identifier", Origin.OBSERVED)
        )

    tactics = _attr(alert, "mitre_tactics") or []
    techniques = _attr(alert, "mitre_techniques") or []
    if tactics or techniques:
        # The mapping is carried by the source's own rule metadata, so it is a
        # property of the alert rather than something Heimdall concluded.
        parts = []
        if tactics:
            parts.append("tactics " + ", ".join(str(t) for t in tactics))
        if techniques:
            parts.append("techniques " + ", ".join(str(t) for t in techniques))
        explanation.why_flagged.append(
            Statement("The source rule maps to ATT&CK " + "; ".join(parts), Origin.OBSERVED)
        )

    for label, value in (
        ("Source address", _attr(alert, "source_ip")),
        ("Destination address", _attr(alert, "dest_ip")),
        ("Account", _attr(alert, "user")),
        ("Host", _attr(alert, "agent_name") or _attr(alert, "agent_id")),
        ("Log source", _attr(alert, "location")),
        ("Decoder", _attr(alert, "decoder")),
    ):
        if value:
            explanation.evidence.append(Statement(f"{label}: {value}", Origin.OBSERVED))

    raw = _attr(alert, "raw_log")
    if raw:
        trimmed = str(raw).strip()
        if len(trimmed) > 300:
            trimmed = trimmed[:297] + "..."
        explanation.evidence.append(Statement(f"Raw log: {trimmed}", Origin.OBSERVED))


def _describe_severity(explanation: AlertExplanation, alert: Any) -> None:
    severity = _enum_value(_attr(alert, "severity")) or ""
    explanation.severity = str(severity)
    explanation.severity_meaning = SEVERITY_MEANING.get(
        str(severity).lower(),
        "no severity was recorded, so its urgency is unknown",
    )


def _describe_detection(
    explanation: AlertExplanation, detection: Any, classification: Any
) -> None:
    """What the detectors said, or why they declined to say anything."""
    if classification is not None:
        predicted = _attr(classification, "predicted_class")
        confidence = _attr(classification, "confidence")
        family = _enum_value(_attr(classification, "model_family")) or "detector"
        version = _attr(classification, "model_version") or ""
        if predicted:
            text = f"The {family} classified this as {predicted}"
            if isinstance(confidence, (int, float)):
                text += f" at {float(confidence):.0%} confidence"
            explanation.why_flagged.append(
                Statement(text, Origin.DERIVED, source=f"{family} {version}".strip())
            )

    if detection is None:
        return

    for key in ("lstm_mapping", "cnn_mapping"):
        mapping = _attr(detection, key)
        if not isinstance(mapping, dict):
            continue
        if str(mapping.get("mapping_status", "")) != "unsupported":
            continue
        coverage = mapping.get("coverage")
        minimum = mapping.get("min_coverage")
        schema = mapping.get("schema_id", "the detector schema")
        # Reported as the decision it is. An analyst reading "no model output"
        # should know the model refused rather than that it found nothing.
        explanation.why_flagged.append(
            Statement(
                f"The {key.split('_')[0].upper()} declined to score this alert: "
                f"{_percent(coverage)} of the {schema} features were present, below the "
                f"{_percent(minimum)} minimum. This alert source does not carry the "
                f"features that model needs.",
                Origin.DERIVED,
            )
        )

    status = _attr(detection, "status")
    if status and not explanation.by_origin(Origin.DERIVED):
        explanation.why_flagged.append(
            Statement(f"Detection status: {status}", Origin.DERIVED)
        )


def _describe_verdict(explanation: AlertExplanation, triage: Any) -> None:
    """Map the reasoning service's verdict onto the four reported categories."""
    if triage is None:
        explanation.verdict = "inconclusive"
        explanation.verdict_basis.append(
            Statement(
                "Nothing has assessed this alert yet. Run `investigate` to add a "
                "reasoned verdict.",
                Origin.OBSERVED,
            )
        )
        return

    raw_verdict = str(
        _enum_value(_attr(triage, "final_verdict") or _attr(triage, "verdict")) or ""
    ).lower()
    confidence = _attr(triage, "confidence")
    confidence = float(confidence) if isinstance(confidence, (int, float)) else None
    explanation.confidence = confidence

    if raw_verdict == "escalate":
        # Confidence decides between the two adverse categories rather than
        # both being reported as "malicious": an uncertain escalation is a
        # reason to look, not a conclusion.
        explanation.verdict = (
            "malicious"
            if confidence is not None and confidence >= MALICIOUS_CONFIDENCE_FLOOR
            else "suspicious"
        )
    elif raw_verdict == "monitor":
        explanation.verdict = "suspicious"
    elif raw_verdict == "benign":
        explanation.verdict = "benign"
    else:
        explanation.verdict = "inconclusive"

    basis = f"The reasoning service returned {raw_verdict or 'no verdict'}"
    if confidence is not None:
        basis += f" at {confidence:.0%} confidence"
    explanation.verdict_basis.append(Statement(basis, Origin.INFERRED))

    for step in list(_attr(triage, "reasoning_steps") or [])[:6]:
        explanation.verdict_basis.append(Statement(str(step), Origin.INFERRED))

    if _attr(triage, "needs_review"):
        explanation.verdict_basis.append(
            Statement(
                "This verdict was flagged for human review by the decision policy.",
                Origin.DERIVED,
            )
        )

    for finding in list(_attr(triage, "findings") or [])[:4]:
        statement = _attr(finding, "statement") or str(finding)
        explanation.evidence.append(Statement(str(statement), Origin.INFERRED))


def _describe_next_steps(explanation: AlertExplanation, alert: Any, triage: Any) -> None:
    """What to look at next.

    The deterministic suggestions come first and are not inference: they are
    queries this CLI can run against observed fields. The model's suggestions
    follow, labelled, so an analyst with no model still gets somewhere useful.
    """
    host = _attr(alert, "agent_name") or _attr(alert, "agent_id")
    source_ip = _attr(alert, "source_ip")
    user = _attr(alert, "user")

    if source_ip:
        explanation.next_steps.append(
            Statement(f"Other alerts from this address: alerts --source-ip {source_ip}", Origin.OBSERVED)
        )
    if host:
        explanation.next_steps.append(
            Statement(f"Other alerts on this host: alerts --host {host}", Origin.OBSERVED)
        )
    if user:
        explanation.next_steps.append(
            Statement(f"Other alerts for this account: alerts --user {user}", Origin.OBSERVED)
        )
    if not explanation.is_assessed:
        explanation.next_steps.append(
            Statement(f"Assess it: investigate {explanation.alert_id}", Origin.OBSERVED)
        )
    explanation.next_steps.append(
        Statement(
            f"Collect evidence without acting: forensics {explanation.alert_id}",
            Origin.OBSERVED,
        )
    )

    for action in list(_attr(triage, "recommended_actions") or [])[:5] if triage else []:
        explanation.next_steps.append(Statement(str(action), Origin.INFERRED))


def _add_caveats(explanation: AlertExplanation, triage: Any, detection: Any) -> None:
    if triage is not None:
        explanation.caveats.append(
            "Lines marked inferred are a language model's judgement, not established fact. "
            "The observed lines hold regardless of whether the model is right."
        )
    if not explanation.is_assessed:
        explanation.caveats.append(
            "No verdict was available, so this is a description of the evidence rather "
            "than an assessment of it."
        )
    if detection is not None and any(
        isinstance(_attr(detection, key), dict)
        and str(_attr(detection, key).get("mapping_status", "")) == "unsupported"
        for key in ("lstm_mapping", "cnn_mapping")
    ):
        explanation.caveats.append(
            "A detector declined to score this alert for lack of required features. That "
            "is a schema gap, not a finding that the activity is benign."
        )


# ── Rendering ───────────────────────────────────────────────────────────────

_ORIGIN_STYLE = {
    Origin.OBSERVED: "green",
    Origin.DERIVED: "cyan",
    Origin.INFERRED: "yellow",
}

_ORIGIN_LABEL = {
    Origin.OBSERVED: "observed",
    Origin.DERIVED: "derived",
    Origin.INFERRED: "model",
}

_VERDICT_STYLE = {
    "malicious": "bold red",
    "suspicious": "yellow",
    "benign": "green",
    "inconclusive": "dim",
}


def render_explanation(explanation: AlertExplanation, console: Any) -> None:
    """Print the explanation, grouped so provenance is visible at a glance."""
    from rich.panel import Panel

    verdict_style = _VERDICT_STYLE.get(explanation.verdict, "white")
    header = (
        f"[{verdict_style}]{explanation.verdict.upper()}[/{verdict_style}]"
        f" — {explanation.verdict_meaning}"
    )
    if explanation.confidence is not None:
        header += f"\nConfidence: {explanation.confidence:.0%}"
    if explanation.model:
        header += f"\nModel: {explanation.model}"
    header += f"\nSeverity: {explanation.severity or 'unrecorded'} — {explanation.severity_meaning}"
    header += f"\n[dim]Explanation source: {explanation.provenance}[/dim]"

    console.print(
        Panel(header, title=f"[bold]explain {explanation.alert_id}[/bold]", border_style=verdict_style)
    )

    for title, statements in (
        ("What happened", explanation.what_happened),
        ("Why it was flagged", explanation.why_flagged),
        ("Supporting evidence", explanation.evidence),
        ("Basis for the verdict", explanation.verdict_basis),
        ("What to look at next", explanation.next_steps),
    ):
        if not statements:
            continue
        console.print(f"\n[bold]{title}[/bold]")
        for statement in statements:
            style = _ORIGIN_STYLE[statement.origin]
            label = _ORIGIN_LABEL[statement.origin]
            console.print(f"  [{style}]({label})[/{style}] {statement.rendered()}")

    if explanation.caveats:
        console.print("\n[bold]Read this with[/bold]")
        for caveat in explanation.caveats:
            console.print(f"  [dim]- {caveat}[/dim]")


# ── Helpers ─────────────────────────────────────────────────────────────────


def _attr(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value)


def _percent(value: Any) -> str:
    if isinstance(value, (int, float)):
        return f"{float(value):.1%}"
    return "an unknown share"
