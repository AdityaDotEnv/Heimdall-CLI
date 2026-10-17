"""Single implementation of IOC grounding for the reasoning layer (issue #135).

Before this module, ``triage._ground_iocs`` and
``HallucinationGuard.find_hallucinated_iocs`` each did their own substring
check over their own copy of "the text the LLM was shown"
(``triage._collect_input_text`` included the XAI explanation,
``hallucination_guard.collect_alert_text`` did not), and the triager
silently dropped ungrounded IOCs *before* the guard ever saw them -- so the
guard could never report a hallucinated IOC from the live pipeline.

Now both use :class:`EvidenceIndex` and :func:`assess_iocs`:

* the evidence the LLM was shown is held as named sources
  (``alert.source_ip``, ``alert.raw_log``, ``context.related_alerts``,
  ``log_entries[2]``, ``explanation`` ...), so a supported IOC carries
  references to where it was found;
* matching is whole-token, so ``10.0.0.5`` is *not* supported by
  ``10.0.0.50`` (plain substring matching accepted it);
* every IOC is classified ``supported`` / ``inferred`` / ``unsupported``
  and the full assessment list is kept for audit.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from src.models.triage_result import EvidenceFinding, ExtractedIOC, IOCSupport, TriageResult

# IOC types whose canonical form is case-insensitive.
_CASE_INSENSITIVE_TYPES = {"hash", "domain", "email", "url"}


@dataclass
class EvidenceIndex:
    """The evidence an LLM was given, as ``(source_name, text)`` pairs."""

    sources: list[tuple[str, str]] = field(default_factory=list)

    def add(self, name: str, value: Any) -> None:
        if value is None or value == "" or value == [] or value == {}:
            return
        text = value if isinstance(value, str) else json.dumps(value, default=str, sort_keys=True)
        self.sources.append((name, text))

    @property
    def source_names(self) -> set[str]:
        names = {name for name, _ in self.sources}
        # Allow coarse references such as "log_entries" or "alert".
        names |= {name.split("[")[0] for name in names}
        names |= {name.split(".")[0] for name in names}
        return names

    def text(self) -> str:
        """All evidence as one string (the historical ``input_text`` shape)."""
        return " ".join(text for _, text in self.sources)

    def locate(self, value: str, ioc_type: str = "") -> list[str]:
        """Names of the sources in which ``value`` occurs as a whole token."""
        pattern = _token_pattern(value, ioc_type)
        return [name for name, text in self.sources if pattern.search(text)]

    @classmethod
    def from_text(cls, text: str, name: str = "input_text") -> "EvidenceIndex":
        index = cls()
        index.add(name, text)
        return index


def _token_pattern(value: str, ioc_type: str = "") -> re.Pattern[str]:
    flags = re.IGNORECASE if ioc_type.lower() in _CASE_INSENSITIVE_TYPES else 0
    escaped = re.escape(value.strip())
    # Not glued to a neighbouring alphanumeric character, and not one more
    # octet of a longer dotted number (10.0.0.5 vs 10.0.0.50 / 110.0.0.5).
    return re.compile(rf"(?<![A-Za-z0-9])(?<!\d\.){escaped}(?![A-Za-z0-9])(?!\.\d)", flags)


def build_evidence_index(
    alert: Any,
    context: Any = None,
    log_entries: Optional[Iterable[str]] = None,
    explanation: Optional[dict] = None,
) -> EvidenceIndex:
    """Collect everything the triage prompt shows the LLM, as named sources.

    This is the one place that defines "the input data" for grounding; the
    triager and the hallucination guard both use it.
    """
    index = EvidenceIndex()
    for name in ("source_ip", "dest_ip", "user", "raw_log", "agent_id", "agent_name", "rule_description"):
        index.add(f"alert.{name}", getattr(alert, name, None))
    index.add("alert.full_log", getattr(alert, "full_log", None))
    summary = getattr(context, "summary_text", None) if context is not None else None
    index.add("context.related_alerts", summary)
    for position, entry in enumerate(log_entries or []):
        index.add(f"log_entries[{position}]", entry)
    if explanation:
        index.add("explanation", explanation)
    return index


def collect_input_text(
    alert: Any,
    context: Any = None,
    log_entries: Optional[Iterable[str]] = None,
    explanation: Optional[dict] = None,
) -> str:
    """The evidence as one string -- kept for callers that store ``input_text``."""
    return build_evidence_index(alert, context, log_entries, explanation).text()


def classify_ioc(ioc: ExtractedIOC, index: EvidenceIndex) -> ExtractedIOC:
    """Return a copy of ``ioc`` with ``support`` and ``evidence_refs`` set."""
    refs = index.locate(ioc.value, ioc.ioc_type)
    if refs:
        support = IOCSupport.SUPPORTED
    elif ioc.basis == "inferred":
        support = IOCSupport.INFERRED
    else:
        support = IOCSupport.UNSUPPORTED
    return ioc.model_copy(update={"support": support, "evidence_refs": refs})


def assess_iocs(iocs: Iterable[ExtractedIOC], index: EvidenceIndex) -> list[ExtractedIOC]:
    return [classify_ioc(ioc, index) for ioc in iocs]


def unsupported_iocs(assessments: Iterable[ExtractedIOC]) -> list[ExtractedIOC]:
    return [a for a in assessments if a.support is IOCSupport.UNSUPPORTED]


def ground_result(result: TriageResult, index: EvidenceIndex) -> TriageResult:
    """Apply grounding to a parsed triage result.

    * ``ioc_assessments`` -- every IOC the model returned, classified;
    * ``extracted_iocs`` -- only ``supported`` IOCs (safe to treat as observed);
    * ``inferred_iocs`` -- IOCs the model declared inferred, kept separate;
    * findings whose evidence references do not resolve to a supplied
      evidence source are demoted to ``assumptions``.
    """
    candidates = result.ioc_assessments or result.extracted_iocs
    assessments = assess_iocs(candidates, index)
    supported = [a for a in assessments if a.support is IOCSupport.SUPPORTED]
    inferred = [a for a in assessments if a.support is IOCSupport.INFERRED]

    known = index.source_names
    findings: list[EvidenceFinding] = []
    assumptions = list(result.assumptions)
    for finding in result.findings:
        valid_refs = [ref for ref in finding.evidence_refs if ref in known]
        if valid_refs:
            findings.append(finding.model_copy(update={"evidence_refs": valid_refs}))
        else:
            assumptions.append(f"{finding.statement} (no supplied evidence referenced)")

    return result.model_copy(
        update={
            "ioc_assessments": assessments,
            "extracted_iocs": supported,
            "inferred_iocs": inferred,
            "findings": findings,
            "assumptions": assumptions,
        }
    )
