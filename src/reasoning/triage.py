"""AlertTriager — chain-of-thought triage step of the LLM reasoning layer.

Builds a triage prompt covering the four required stages (relevance
indicators, alert history, log correlation, IOC extraction), sends it to
the local Ollama model via ``LLMClient``, and validates the response
against the ``TriageResult`` Pydantic schema.

If the LLM response fails JSON parsing or Pydantic validation, a
format-reminder retry prompt is sent.  At most **2 format retries** are
attempted (3 total LLM calls for one triage operation).  This is separate
from ``LLMClient``'s own HTTP/transport retry mechanism, which is not
modified or interfered with.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Optional

from pydantic import ValidationError

from src.models import Alert
from src.models.triage_result import TriageResult

from .context_window import CorrelationContext
from .ioc_grounding import EvidenceIndex, build_evidence_index, collect_input_text, ground_result, unsupported_iocs
from .llm_client import LLMClient
from .triage_prompts import build_retry_prompt, build_triage_prompt, get_retry_prompt_artifact, get_triage_prompt_artifact
from src.security.log_redaction import safe_log_excerpt

logger = logging.getLogger(__name__)

# Strips ```json ... ``` / ``` ... ``` fences some models wrap JSON in
# despite being asked for raw JSON.  Same pattern as campaign_correlator.
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)

# Maximum number of format/schema retries (not counting the initial call).
_MAX_FORMAT_RETRIES = 2


class TriageError(RuntimeError):
    """Raised when the LLM's response cannot be parsed/validated as a
    ``TriageResult`` after exhausting all format retries."""


def _collect_input_text(
    alert: Alert,
    context: CorrelationContext,
    log_entries: Optional[list[str]],
    explanation: Optional[dict] = None,
) -> str:
    """Concatenate all input data the LLM was given, for IOC grounding.

    Thin wrapper over :func:`src.reasoning.ioc_grounding.collect_input_text`
    -- the single definition shared with the hallucination guard.
    """
    return collect_input_text(alert, context, log_entries, explanation)


def _ground_iocs(result: TriageResult, input_text: str | EvidenceIndex) -> TriageResult:
    """Classify extracted IOCs against the input data (see ``ioc_grounding``).

    Unsupported IOCs are removed from ``extracted_iocs`` but kept, classified,
    in ``ioc_assessments`` so the hallucination guard and the audit trail
    still see them (previously they were silently dropped here, before the
    guard could flag them).
    """
    index = input_text if isinstance(input_text, EvidenceIndex) else EvidenceIndex.from_text(input_text)
    grounded = ground_result(result, index)
    dropped = len(unsupported_iocs(grounded.ioc_assessments))
    if dropped:
        logger.warning(
            "triage_ioc_grounding unsupported=%d (values not found in input data)",
            dropped,
        )
    return grounded


# Top-level keys the model may return. Anything else (including the
# application-only fields such as raw_prompt) means the output does not
# follow the contract and is rejected so the format retry can correct it.
_ALLOWED_OUTPUT_KEYS = {
    "verdict",
    "confidence",
    "reasoning_steps",
    "recommended_actions",
    "extracted_iocs",
    "findings",
    "assumptions",
    "hypotheses",
}
# Per-IOC keys the model may set; support/evidence_refs are assigned by grounding.
_ALLOWED_IOC_KEYS = {"ioc_type", "value", "context", "basis"}


def _parse_and_validate(raw_text: str) -> TriageResult:
    """Parse raw LLM text as JSON and validate via Pydantic.

    Raises ``TriageError`` on any parsing or validation failure.
    """
    cleaned = _CODE_FENCE_RE.sub("", raw_text.strip()).strip()

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise TriageError(
            f"Could not parse LLM response as JSON: {exc}"
        ) from None

    if not isinstance(data, dict):
        raise TriageError(
            f"LLM response was JSON but not a JSON object: {type(data).__name__}"
        )

    unexpected = sorted(set(data) - _ALLOWED_OUTPUT_KEYS)
    if unexpected:
        raise TriageError(f"LLM response has unexpected field(s): {', '.join(unexpected)}")

    iocs = data.get("extracted_iocs")
    if isinstance(iocs, list):
        cleaned_iocs = []
        for ioc in iocs:
            if isinstance(ioc, dict):
                # Grounding fields are the application's job; never trust them from the model.
                extra = sorted(set(ioc) - _ALLOWED_IOC_KEYS - {"support", "evidence_refs"})
                if extra:
                    raise TriageError(f"extracted_iocs entry has unexpected field(s): {', '.join(extra)}")
                ioc = {k: v for k, v in ioc.items() if k in _ALLOWED_IOC_KEYS}
            cleaned_iocs.append(ioc)
        data = {**data, "extracted_iocs": cleaned_iocs}

    try:
        return TriageResult.model_validate(data)
    except ValidationError as exc:
        raise TriageError(
            f"LLM response failed Pydantic validation: {exc}"
        ) from None


class AlertTriager:
    """Coordinates prompt construction, LLM calling, and response
    validation for the chain-of-thought triage step.

    Uses ``LLMClient`` directly (not ``OllamaClient``) — per the repo's
    guidance that new code needing per-call model selection should use
    ``LLMClient``.

    ``max_format_retries`` controls how many format/schema retry prompts
    are sent when the LLM's response fails validation.  Default is 2,
    meaning at most 3 total LLM calls per triage (1 initial + 2 retries).
    This is entirely separate from ``LLMClient``'s HTTP-level retries.
    """

    def __init__(
        self,
        llm_client: LLMClient,
        model: str,
        max_format_retries: int = _MAX_FORMAT_RETRIES,
        generation_options: Optional[dict] = None,
    ) -> None:
        self.llm_client = llm_client
        self.model = model
        self.max_format_retries = max_format_retries
        # Backend sampling options (e.g. {"temperature": 0, "seed": 42}) for
        # reproducible evaluation runs; None = backend defaults.
        self.generation_options = generation_options
        # Number of LLM calls made by the most recent triage() (1 = no retry).
        self.last_attempts: int = 0

    def triage(
        self,
        alert: Alert,
        context: CorrelationContext,
        log_entries: Optional[list[str]] = None,
        explanation: Optional[dict] = None,
    ) -> TriageResult:
        """Run chain-of-thought triage on an alert.

        Returns a validated ``TriageResult`` or raises ``TriageError`` if
        the LLM cannot produce a valid response within the retry budget.
        """
        prompt = build_triage_prompt(alert, context, log_entries, explanation)
        evidence = build_evidence_index(alert, context, log_entries, explanation)
        input_text = evidence.text()
        triage_hash = get_triage_prompt_artifact().hash

        # Initial attempt.
        self.last_attempts = 1
        gen = self._generate(prompt, triage_hash)
        raw_text = gen.text

        last_error: str = ""
        for attempt in range(1 + self.max_format_retries):
            try:
                result = _parse_and_validate(raw_text)
                result = _ground_iocs(result, evidence)
                
                # Attach raw strings for hallucination guard.
                result.raw_prompt = prompt
                result.raw_response = raw_text
                result.input_text = input_text
                
                logger.info(
                    "triage_complete alert_id=%s verdict=%s confidence=%.2f "
                    "format_retries=%d",
                    alert.id,
                    result.verdict.value,
                    result.confidence,
                    attempt,
                )
                return result
            except TriageError as exc:
                last_error = str(exc)
                # Pydantic's ValidationError message can include the
                # offending input value verbatim — if a malformed/
                # adversarial LLM response reflected alert content (e.g.
                # source_ip, user) into a wrongly-typed field, that value
                # would otherwise be logged to stdout unbounded. The
                # *retry prompt* below still gets the untruncated
                # `last_error`, since the model producing the error needs
                # to see exactly what was wrong with its own output —
                # only the log line is bounded.
                logger.warning(
                    "triage_validation_failed alert_id=%s attempt=%d error=%s",
                    alert.id,
                    attempt + 1,
                    safe_log_excerpt(last_error),
                )

                # If retries remain, send a format-reminder prompt.
                if attempt < self.max_format_retries:
                    retry_prompt = build_retry_prompt(raw_text, last_error)
                    retry_hash = get_retry_prompt_artifact().hash
                    self.last_attempts += 1
                    gen = self._generate(retry_prompt, retry_hash)
                    raw_text = gen.text

        raise TriageError(
            f"Triage failed after {1 + self.max_format_retries} LLM call(s): "
            f"{last_error}"
        )

    def _generate(self, prompt: str, prompt_hash: str) -> Any:
        kwargs: dict[str, Any] = {"model": self.model, "json_format": True, "prompt_hash": prompt_hash}
        if self.generation_options:
            kwargs["options"] = self.generation_options
        return self.llm_client.generate(prompt, **kwargs)
