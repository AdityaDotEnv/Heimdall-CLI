"""HallucinationGuard — LLM response validation for the reasoning layer
(issue 18).

Two independent checks are run against every triage result:

1. **Verdict cross-check.** The primary LLM's ``TriageVerdict`` is compared
   against the CNN/LSTM detection layer's ``ThreatClassification`` for the
   same alert. Disagreement (one side says malicious, the other benign) is
   flagged as a ``CONFLICT`` and surfaced for analyst review, rather than
   silently trusting either model.

2. **IOC grounding check.** Every IOC the LLM claims to have extracted is
   independently re-checked against the same input text the LLM was given.
   Any value that doesn't actually appear there is a hallucination.

   Note: ``AlertTriager`` (src/reasoning/triage.py) already does a light
   version of this grounding check and silently drops ungrounded IOCs
   before returning its result — that's a best-effort cleanup baked into
   the triage step itself. This guard's check is deliberately independent
   and re-runs the same kind of check as an auditable, standalone
   component: callers that want the audit trail (and the secondary-model
   confirmation below) should run the guard against the *pre-cleanup*
   ``TriageResult`` and IOC list, not assume ``AlertTriager`` already
   covered it.

When either check finds a problem, a secondary, independent model is
asked to arbitrate (AC: "Secondary LLM validation: pass LLM reasoning to
Llama 3.3 for confirmation") — see ``guard_prompts.py``. This call is
best-effort: if the secondary model is unavailable or returns something
unparseable, the guard still returns a ``ConflictRecord`` with
``secondary_validation=None`` rather than failing the whole check, since
the primary/ML conflict is itself already actionable without it.

Every check whose ``status`` is not ``AGREEMENT``, or that found any
hallucinated IOCs, is persisted via ``ConflictStore`` with the full
triage prompt/response for audit (AC: "Log all conflicts with full
prompt + response for audit").
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TYPE_CHECKING, Optional

from pydantic import ValidationError

if TYPE_CHECKING:
    from src.reasoning.antares_client import AntaresClient

from src.models import Alert
from src.models.conflict import (
    ConflictRecord,
    ConflictStatus,
    HallucinatedIOC,
    SecondaryValidation,
    SecondaryValidationVerdict,
)
from src.models.threat_classification import ThreatClassification
from src.models.triage_result import ExtractedIOC, TriageResult, TriageVerdict

from .context_window import CorrelationContext
from .conflict_store import ConflictStore
from .ioc_grounding import EvidenceIndex, assess_iocs, collect_input_text, unsupported_iocs
from .guard_prompts import build_secondary_validation_prompt, get_secondary_validation_prompt_artifact
from .llm_client import LLMClient, LLMClientError
from src.security.log_redaction import safe_log_excerpt

logger = logging.getLogger(__name__)

# Same fence-stripping pattern used by triage.py / campaign_correlator.py —
# some models wrap JSON in ```json ... ``` despite being asked for raw JSON.
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)

# TriageVerdicts that count as "the LLM thinks this is malicious" for the
# purpose of cross-checking against the ML detection layer. BENIGN is the
# only verdict that counts as "not malicious" — MONITOR still means the
# LLM didn't clear the alert, so treating it as agreement with a benign ML
# call would hide a real disagreement from the analyst.
_LLM_MALICIOUS_VERDICTS = {TriageVerdict.ESCALATE, TriageVerdict.MONITOR}

_SECONDARY_VERDICT_MAP = {
    "agrees_with_llm": SecondaryValidationVerdict.AGREES_WITH_LLM,
    "agrees_with_ml": SecondaryValidationVerdict.AGREES_WITH_ML,
    "inconclusive": SecondaryValidationVerdict.INCONCLUSIVE,
}


def collect_alert_text(
    alert: Alert,
    context: Optional[CorrelationContext] = None,
    log_entries: Optional[list[str]] = None,
) -> str:
    """Concatenate every field the LLM was actually shown, for IOC grounding.

    Delegates to :func:`src.reasoning.ioc_grounding.collect_input_text`, the
    single definition shared with ``AlertTriager`` (issue #135), so the two
    can no longer disagree about what "the input" was.
    """
    return collect_input_text(alert, context, log_entries)


def find_hallucinated_iocs(iocs: list[ExtractedIOC], input_text: str | EvidenceIndex) -> list[HallucinatedIOC]:
    """Return the IOCs claimed as observed whose value does not occur in the input.

    Uses the same whole-token matcher as the triager. IOCs the model itself
    declared ``inferred`` are not hallucinations (they are reported
    separately and never treated as observed evidence).
    """
    index = input_text if isinstance(input_text, EvidenceIndex) else EvidenceIndex.from_text(input_text)
    return [
        HallucinatedIOC(ioc_type=a.ioc_type, value=a.value)
        for a in unsupported_iocs(assess_iocs(iocs, index))
    ]


def compare_verdicts(
    triage_result: TriageResult,
    ml_classification: ThreatClassification,
) -> tuple[ConflictStatus, Optional[bool], bool]:
    """Compare the LLM triage verdict against the ML classification.

    Returns ``(status, llm_says_malicious, ml_says_malicious)``.
    ``llm_says_malicious`` is ``None`` when the LLM verdict was
    ``insufficient_data`` — there's nothing to compare in that case, so
    the status is ``INSUFFICIENT_DATA`` rather than a false agreement or
    conflict.
    """
    ml_says_malicious = ml_classification.predicted_class.strip().lower() != "benign"

    if triage_result.verdict == TriageVerdict.INSUFFICIENT_DATA:
        return ConflictStatus.INSUFFICIENT_DATA, None, ml_says_malicious

    llm_says_malicious = triage_result.verdict in _LLM_MALICIOUS_VERDICTS
    status = ConflictStatus.AGREEMENT if llm_says_malicious == ml_says_malicious else ConflictStatus.CONFLICT
    return status, llm_says_malicious, ml_says_malicious


def _prune_invalid_techniques(triage_result: TriageResult) -> list[str]:
    """Drop ATT&CK technique IDs the model invented, keeping a record.

    Returns the rejected IDs. The mapping on the result is rewritten in place
    so that nothing downstream -- the report, the response recommendation --
    can act on an ID that did not survive validation.
    """
    from src.mitre.mapping import validate_techniques
    from src.models.mitre import MappingBasis

    mapping = getattr(triage_result, "mitre", None)
    if mapping is None or not mapping.techniques:
        return []

    valid, invalid = validate_techniques(mapping.techniques)
    if not invalid:
        return []

    logger.warning(
        "triage_mitre_rejected alert_verdict=%s rejected=%s",
        triage_result.verdict.value,
        ",".join(invalid),
    )
    mapping.techniques = valid
    mapping.rejected_techniques = [*mapping.rejected_techniques, *invalid]
    if not valid and mapping.basis is MappingBasis.MODEL_CITED:
        mapping.basis = MappingBasis.UNMAPPABLE
        mapping.reason = "every technique the model cited failed validation"
    return invalid


class HallucinationGuard:
    """Coordinates the verdict cross-check, IOC grounding check, secondary
    validation, and audit logging for one triage result."""

    def __init__(
        self,
        llm_client: LLMClient,
        secondary_model: str,
        store: Optional[ConflictStore] = None,
        secondary_validation_enabled: bool = True,
        secondary_timeout: Optional[float] = None,
        antares_client: Optional[AntaresClient] = None,
    ) -> None:
        self.llm_client = llm_client
        self.secondary_model = secondary_model
        self.store = store
        self.secondary_validation_enabled = secondary_validation_enabled
        self.secondary_timeout = secondary_timeout
        self.antares_client = antares_client

    def check(
        self,
        alert: Alert,
        triage_result: TriageResult,
        ml_classification: ThreatClassification,
        *,
        triage_prompt: str,
        triage_response: str,
        input_text: Optional[str] = None,
        context: Optional[CorrelationContext] = None,
        log_entries: Optional[list[str]] = None,
    ) -> ConflictRecord:
        """Run the full hallucination-guard check for one alert's triage.

        `input_text` overrides the text used for IOC grounding; if not
        given it's built from `alert` (+ optional `context` /
        `log_entries`) via `collect_alert_text`, matching what the triage
        prompt actually contained.
        """
        if input_text is None:
            input_text = collect_alert_text(alert, context, log_entries)

        # Check the *pre-cleanup* IOC list: the triager keeps every IOC the model
        # returned in ioc_assessments; extracted_iocs only holds supported ones.
        candidates = triage_result.ioc_assessments or triage_result.extracted_iocs
        hallucinated_iocs = find_hallucinated_iocs(candidates, input_text)
        status, llm_says_malicious, ml_says_malicious = compare_verdicts(triage_result, ml_classification)

        # ATT&CK IDs the model cited are checked the same way its IOCs are: a
        # well-formed but non-existent technique (T1021.999) is exactly what a
        # language model invents when asked to cite one, and it is more
        # convincing than a malformed string. Rejected IDs are moved to
        # `rejected_techniques` rather than deleted -- a model fabricating
        # ATT&CK references is a hallucination signal worth measuring.
        invalid_techniques = _prune_invalid_techniques(triage_result)

        needs_review = (
            status == ConflictStatus.CONFLICT
            or bool(hallucinated_iocs)
            or bool(invalid_techniques)
        )

        secondary_validation: Optional[SecondaryValidation] = None
        antares_validation: Optional[SecondaryValidation] = None
        if needs_review and self.secondary_validation_enabled:
            secondary_validation, antares_validation = self._run_secondary_validation(alert, triage_result, ml_classification)

        record = ConflictRecord(
            id=str(uuid.uuid4()),
            alert_id=alert.id,
            status=status,
            llm_verdict=triage_result.verdict,
            llm_confidence=triage_result.confidence,
            llm_says_malicious=llm_says_malicious,
            ml_model_family=ml_classification.model_family,
            ml_predicted_class=ml_classification.predicted_class,
            ml_confidence=ml_classification.confidence,
            ml_says_malicious=ml_says_malicious,
            hallucinated_iocs=hallucinated_iocs,
            secondary_validation=secondary_validation,
            antares_validation=antares_validation,
            triage_prompt=triage_prompt,
            triage_response=triage_response,
        )

        if needs_review:
            logger.warning(
                "triage_conflict_detected alert_id=%s status=%s llm_verdict=%s "
                "ml_predicted_class=%s hallucinated_iocs=%d secondary_validation=%s "
                "antares_validation=%s",
                alert.id,
                status.value,
                triage_result.verdict.value,
                ml_classification.predicted_class,
                len(hallucinated_iocs),
                secondary_validation.verdict.value if secondary_validation else "not_run",
                antares_validation.verdict.value if antares_validation else "not_run",
            )
            if self.store is not None:
                try:
                    self.store.save(record)
                    record.audit_persisted = True
                except Exception as exc:  # noqa: BLE001 - audit failure must not lose the conflict
                    # The conflict itself is still returned (and routed as a
                    # conflict); the failure to persist it is surfaced, not hidden.
                    record.audit_persisted = False
                    record.audit_error = f"{type(exc).__name__}: {exc}"
                    logger.error(
                        "conflict_store_write_failed alert_id=%s conflict_id=%s error=%s",
                        alert.id,
                        record.id,
                        safe_log_excerpt(record.audit_error),
                    )
        else:
            logger.info(
                "triage_agreement alert_id=%s llm_verdict=%s ml_predicted_class=%s",
                alert.id,
                triage_result.verdict.value,
                ml_classification.predicted_class,
            )

        return record

    def _run_secondary_validation(
        self,
        alert: Alert,
        triage_result: TriageResult,
        ml_classification: ThreatClassification,
    ) -> tuple[Optional[SecondaryValidation], Optional[SecondaryValidation]]:
        """Best-effort call to the secondary validator models. Never raises —
        any failure is logged and treated as "no secondary opinion
        available", since the primary/ML conflict is already actionable on
        its own."""
        prompt = build_secondary_validation_prompt(
            alert,
            triage_result,
            ml_classification.model_family,
            ml_classification.predicted_class,
            ml_classification.confidence,
        )

        with ThreadPoolExecutor(max_workers=2) as executor:
            future_llama = executor.submit(self._run_llama_secondary_validation, alert, prompt)
            
            future_antares = None
            if self.antares_client is not None:
                from src.reasoning.antares_secondary_adapter import AntaresSecondaryAdapter
                adapter = AntaresSecondaryAdapter(self.antares_client)
                future_antares = executor.submit(adapter.validate, prompt)

            llama_val = future_llama.result()
            antares_val = future_antares.result() if future_antares else None

        return llama_val, antares_val

    def _run_llama_secondary_validation(self, alert: Alert, prompt: str) -> Optional[SecondaryValidation]:
        try:
            sv_hash = get_secondary_validation_prompt_artifact().hash
            gen = self.llm_client.generate(
                prompt,
                model=self.secondary_model,
                timeout=self.secondary_timeout,
                json_format=True,
                prompt_hash=sv_hash,
            )
        except LLMClientError as exc:
            logger.warning(
                "secondary_validation_failed alert_id=%s model=%s error=%s",
                alert.id,
                self.secondary_model,
                exc,
            )
            return None

        cleaned = _CODE_FENCE_RE.sub("", gen.text.strip()).strip()
        try:
            data = json.loads(cleaned)
            verdict_raw = str(data["verdict"]).strip().lower()
            verdict = _SECONDARY_VERDICT_MAP[verdict_raw]
            confidence = float(data["confidence"])
            reasoning = str(data["reasoning"])
            return SecondaryValidation(
                model_name=self.secondary_model,
                verdict=verdict,
                confidence=confidence,
                reasoning=reasoning,
            )
        except (json.JSONDecodeError, KeyError, ValueError, TypeError, ValidationError) as exc:
            logger.warning(
                "secondary_validation_unparseable alert_id=%s model=%s error=%s raw=%s",
                alert.id,
                self.secondary_model,
                exc,
                safe_log_excerpt(gen.text),
            )
            return None
