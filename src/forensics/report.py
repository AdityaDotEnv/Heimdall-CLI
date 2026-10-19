"""Assemble a ForensicReport from an alert and a reconstructed timeline.

The generator is deliberately deterministic apart from one step: the executive
summary, which an LLM writes.  Everything else -- IOC extraction, the
recommendations, the confidence score -- is derived from the evidence by rules
that can be read and argued with, because an analyst has to be able to work
out why the report says what it says.

The LLM is optional.  If no client is configured, or the call fails, the report
is still produced with every other section intact: losing the prose must not
cost the analyst the evidence.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


from src.models.alert import Alert
from src.models.forensic_report import (
    IOC,
    AttackPhase,
    ForensicReport,
    InvestigationStatus,
    TimelineEvent,
)
from src.forensics.timeline import summarize_phases

logger = logging.getLogger(__name__)

TEMPLATE_DIR = Path(__file__).parent / "templates"
REPORT_TEMPLATE = "forensic_report.html.j2"

# No rule-based score should read as certainty to the analyst reading it.
MAX_RULE_BASED_CONFIDENCE = 0.85

_PHASE_COLOURS: dict[str, str] = {
    AttackPhase.INITIAL_ACCESS.value: "#b45309",
    AttackPhase.EXECUTION.value: "#b91c1c",
    AttackPhase.PERSISTENCE.value: "#6d28d9",
    AttackPhase.EXFILTRATION.value: "#be123c",
    AttackPhase.UNKNOWN.value: "#64748b",
}
_STATUS_COLOURS: dict[str, str] = {
    InvestigationStatus.PENDING.value: "#64748b",
    InvestigationStatus.IN_PROGRESS.value: "#0369a1",
    InvestigationStatus.COMPLETE.value: "#15803d",
    InvestigationStatus.FAILED.value: "#b91c1c",
}

# Deliberately strict: a loose IP pattern matches version numbers and a loose
# hash pattern matches any long hex string, and a report full of false
# indicators is worse than one with fewer.
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_URL = re.compile(r"\bhttps?://[^\s<>\"']{3,}", re.IGNORECASE)
_HASH = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")

# Addresses that never belong in a report as an external indicator.
_NON_ROUTABLE_PREFIXES = ("127.", "10.", "192.168.", "169.254.", "0.", "255.")

_RECOMMENDATIONS_BY_PHASE: dict[AttackPhase, tuple[str, ...]] = {
    AttackPhase.INITIAL_ACCESS: (
        "Reset credentials for accounts on the affected host and review authentication logs for reuse elsewhere.",
        "Block the identified external addresses and URLs at the perimeter.",
    ),
    AttackPhase.EXECUTION: (
        "Isolate the host from the network before further triage to stop lateral movement.",
        "Acquire a full memory image if one was not already captured, before the host is rebooted.",
    ),
    AttackPhase.PERSISTENCE: (
        "Audit scheduled tasks, run keys and services on the host, and remove any not explained by a change record.",
        "Rebuild the host from a known-good image rather than cleaning in place.",
    ),
    AttackPhase.EXFILTRATION: (
        "Identify what data the established connections could reach and begin the disclosure assessment.",
        "Preserve NetFlow and proxy logs for the exfiltration window before they age out.",
    ),
}

_SUMMARY_PROMPT = """You are a SOC analyst writing the executive summary of a forensic report.

Alert that triggered the investigation:
  id: {alert_id}
  severity: {severity}
  rule: {rule}
  host: {host}

Reconstructed timeline ({event_count} events):
{timeline}

Phases observed: {phases}

Write 2-3 short paragraphs of plain prose for a technical manager. State what
happened, in what order, and what it means. Reference only the evidence above;
do not invent hosts, files, addresses or times. If the evidence is thin, say
so plainly rather than speculating.

Respond with JSON: {{"exec_summary": "<your paragraphs, separated by \\n\\n>"}}"""


class SummaryClient(Protocol):
    """The slice of LLMClient this module needs, so tests need no HTTP."""

    def generate(self, prompt: str, model: str, **kwargs: Any) -> Any: ...


def extract_iocs(timeline: Sequence[TimelineEvent]) -> list[IOC]:
    """Derive indicators from timeline events, de-duplicated and ordered.

    Both the description and the metadata are searched, since an address can
    appear in either depending on which adapter produced the event. Private
    and loopback addresses are dropped: they are facts about the host, not
    indicators to hunt for elsewhere.
    """
    seen: dict[tuple[str, str], IOC] = {}

    def add(ioc_type: str, value: Any, context: str) -> None:
        text = str(value or "").strip()
        if not text or (ioc_type, text) in seen:
            return
        seen[(ioc_type, text)] = IOC(ioc_type=ioc_type, value=text, context=context)

    for event in timeline:
        context = f"{event.source_tool}: {event.description[:80]}"
        haystack = " ".join(
            [event.description, *(str(v) for v in event.metadata.values() if v not in (None, "", []))]
        )

        for url in _URL.findall(haystack):
            add("url", url.rstrip(".,);'\""), context)
        for address in _IPV4.findall(haystack):
            if not address.startswith(_NON_ROUTABLE_PREFIXES) and not _is_private_172(address):
                add("ip", address, context)
        for digest in _HASH.findall(haystack):
            add("hash", digest, context)

        # A process merely running is not an indicator -- pslist returns every
        # process on the host, so treating each as an IOC would bury the real
        # ones. Only processes implicated in something malicious qualify.
        if (process := event.metadata.get("process")) and event.metadata.get("plugin") != "pslist":
            add("process", process, context)
        if key := event.metadata.get("registry_key"):
            add("registry_key", key, context)
        if path := event.metadata.get("path"):
            add("file_path", path, context)

    return list(seen.values())


def recommend(timeline: Sequence[TimelineEvent], iocs: Sequence[IOC]) -> list[str]:
    """Produce remediation steps for the phases actually observed.

    Recommendations follow the evidence: advice about persistence is only
    given when persistence was seen, so an analyst can trust that every line
    corresponds to something in the timeline.
    """
    phases = {event.phase for event in timeline}
    recommendations: list[str] = []
    for phase, options in _RECOMMENDATIONS_BY_PHASE.items():
        if phase in phases:
            recommendations.extend(options)

    if not recommendations:
        return ["No attack phase could be attributed; review the raw evidence manually before closing."]

    if any(ioc.ioc_type in {"ip", "url"} for ioc in iocs):
        recommendations.append("Submit the extracted network indicators to threat intelligence for enrichment.")
    return recommendations


def confidence_score(timeline: Sequence[TimelineEvent], exec_summary: str | None) -> float:
    """Score how well the evidence supports the report, in [0, 1].

    The score rewards corroboration rather than volume: several sources
    agreeing, and a recognisable attack progression, matter more than a long
    list of events from one tool. It is a triage aid, not a probability.
    """
    if not timeline:
        return 0.0

    attributed = [event for event in timeline if event.phase is not AttackPhase.UNKNOWN]
    if not attributed:
        return 0.1

    sources = {event.source_tool for event in timeline}
    phases = {event.phase for event in attributed}

    score = 0.2
    score += min(len(sources), 3) / 3 * 0.3  # corroboration across tools
    score += min(len(phases), 4) / 4 * 0.3  # a recognisable progression
    score += len(attributed) / len(timeline) * 0.1  # how much could be attributed
    if exec_summary:
        score += 0.1
    # Capped below 1.0 on purpose: this is a rule-based triage aid, and it has
    # no basis for telling an analyst a conclusion is certain.
    return round(min(score, MAX_RULE_BASED_CONFIDENCE), 2)


class ReportGenerator:
    """Turn an alert plus a reconstructed timeline into a ForensicReport."""

    def __init__(
        self,
        llm_client: SummaryClient | None = None,
        model: str = "phi4-mini",
        template_dir: Path | str = TEMPLATE_DIR,
    ) -> None:
        self.llm_client = llm_client
        self.model = model
        # jinja2 is only required for HTML rendering (to_html).  Importing it
        # here rather than at module level avoids breaking test collection of
        # pure-Python forensics tests (report, timeline, IOC extraction) in
        # environments where jinja2 has not yet been installed.
        from jinja2 import Environment, FileSystemLoader, select_autoescape  # noqa: PLC0415
        self.environment = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "j2", "html.j2"], default=True),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def generate(
        self,
        alert: Alert,
        timeline: Sequence[TimelineEvent],
        llm_summary: str | None = None,
        *,
        memory_image_path: str | None = None,
        disk_image_path: str | None = None,
        volatility_plugins_run: Sequence[str] | None = None,
        evidence_tier: str = "real-image",
        finding_provenance: list[dict] | None = None,
    ) -> ForensicReport:
        """Build the report.

        ``llm_summary`` may be supplied by the caller. When it is omitted and
        an LLM client is configured, one is requested; if that fails the
        report is still returned, without prose.

        ``evidence_tier`` labels how the evidence was obtained:
        ``'synthetic-schema'``, ``'fixture-real-output'``, or ``'real-image'``.
        Reports must never label synthetic output as a real forensic
        observation.
        """
        started = datetime.now(timezone.utc)
        events = sorted(timeline, key=lambda event: event.timestamp)

        summary = llm_summary if llm_summary is not None else self._request_summary(alert, events)
        iocs = extract_iocs(events)

        return ForensicReport(
            report_id=f"fr-{uuid.uuid4().hex[:12]}",
            alert_id=alert.id,
            investigator="llm-agent" if self.llm_client else "heimdall-cli",
            status=InvestigationStatus.COMPLETE,
            memory_image_path=memory_image_path,
            disk_image_path=disk_image_path,
            volatility_plugins_run=list(volatility_plugins_run or []),
            findings=[event.description for event in events if event.phase is not AttackPhase.UNKNOWN],
            iocs=iocs,
            timeline=list(events),
            exec_summary=summary,
            recommendations=recommend(events, iocs),
            confidence_score=confidence_score(events, summary),
            evidence_tier=evidence_tier,
            finding_provenance=finding_provenance or [],
            created_at=started,
            completed_at=datetime.now(timezone.utc),
        )

    def _request_summary(self, alert: Alert, events: Sequence[TimelineEvent]) -> str | None:
        """Ask the LLM for prose, returning None rather than raising."""
        if self.llm_client is None:
            return None

        prompt = _SUMMARY_PROMPT.format(
            alert_id=alert.id,
            severity=alert.severity.value,
            rule=alert.rule_description or alert.rule_id or "unknown",
            host=alert.agent_name or "unknown",
            event_count=len(events),
            phases=", ".join(sorted(summarize_phases(events))) or "none",
            timeline="\n".join(
                f"  {event.timestamp.isoformat()}  [{event.phase.value}] {event.source_tool}: {event.description}"
                for event in events[:50]
            )
            or "  (no events)",
        )
        try:
            result = self.llm_client.generate(prompt, model=self.model, json_format=True)
            return _parse_summary(getattr(result, "text", ""))
        except Exception as exc:
            # A report without prose is still evidence; a crashed pipeline is not.
            logger.warning("executive summary generation failed, continuing without it: %s", exc)
            return None

    def to_json(self, report: ForensicReport, *, indent: int = 2) -> str:
        """Serialise the report, leading with the fields the schema names."""
        payload = report.model_dump(mode="json")
        ordered = {
            "report_id": payload["report_id"],
            "alert_id": payload["alert_id"],
            "evidence_tier": payload.get("evidence_tier", "real-image"),
            "exec_summary": payload["exec_summary"],
            "iocs": payload["iocs"],
            "timeline": payload["timeline"],
            "recommendations": payload["recommendations"],
            "confidence_score": payload["confidence_score"],
            "finding_provenance": payload.get("finding_provenance", []),
        }
        ordered.update({key: value for key, value in payload.items() if key not in ordered})
        return json.dumps(ordered, indent=indent, default=str)

    def to_html(self, report: ForensicReport) -> str:
        """Render the printable HTML report."""
        return self.environment.get_template(REPORT_TEMPLATE).render(
            report=report,
            phase_summary=summarize_phases(report.timeline),
            phase_colours=_PHASE_COLOURS,
            status_colour=_STATUS_COLOURS.get(report.status.value, "#64748b"),
            confidence_colour=_confidence_colour(report.confidence_score),
            summary_paragraphs=_paragraphs(report.exec_summary),
        )


def _parse_summary(text: str) -> str | None:
    """Pull the summary out of the model's reply.

    The prompt asks for JSON, but a local model will sometimes return bare
    prose. That is usable, so it is accepted rather than discarded.
    """
    cleaned = (text or "").strip()
    if not cleaned:
        return None
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError:
        return cleaned
    if isinstance(payload, dict):
        for key in ("exec_summary", "summary", "executive_summary"):
            if isinstance(payload.get(key), str) and payload[key].strip():
                return payload[key].strip()
        return None
    return cleaned


def _paragraphs(summary: str | None) -> list[str]:
    if not summary:
        return []
    blocks = [block.strip() for block in re.split(r"\n\s*\n", summary) if block.strip()]
    return blocks or [summary.strip()]


def _confidence_colour(score: float) -> str:
    if score >= 0.7:
        return "#15803d"
    if score >= 0.4:
        return "#b45309"
    return "#b91c1c"


def _is_private_172(address: str) -> bool:
    try:
        return 16 <= int(address.split(".")[1]) <= 31 and address.startswith("172.")
    except (IndexError, ValueError):
        return False
