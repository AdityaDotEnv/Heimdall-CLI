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
from typing import Optional

from pydantic import ValidationError

from src.models import Alert
from src.models.triage_result import TriageResult

from .context_window import CorrelationContext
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
    """Concatenate all input data the LLM was given, for IOC grounding."""
    parts: list[str] = []

    # Alert fields that might contain IOC values.
    for field_val in (
        alert.source_ip,
        alert.dest_ip,
        alert.user,
        alert.raw_log,
        alert.agent_id,
        alert.agent_name,
        alert.rule_description,
    ):
        if field_val:
            parts.append(str(field_val))

    if alert.full_log:
        parts.append(json.dumps(alert.full_log, default=str))

    # Related alert summaries.
    if context.summary_text:
        parts.append(context.summary_text)

    # Additional log entries.
    if log_entries:
        parts.extend(log_entries)

    if explanation:
        parts.append(json.dumps(explanation, default=str))

    return " ".join(parts)


def _ground_iocs(result: TriageResult, input_text: str) -> TriageResult:
    """Remove extracted IOCs whose values don't appear in the input data.

    Lightweight post-validation grounding check — doesn't introduce major
    new architecture, just verifies that extracted IOC values are actually
    present in the text the LLM was given.
    """
    if not result.extracted_iocs:
        return result

    grounded = [ioc for ioc in result.extracted_iocs if ioc.value in input_text]
    dropped = len(result.extracted_iocs) - len(grounded)
    if dropped:
        logger.warning(
            "triage_ioc_grounding dropped=%d (values not found in input data)",
            dropped,
        )

    return result.model_copy(update={"extracted_iocs": grounded})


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
    ) -> None:
        self.llm_client = llm_client
        self.model = model
        self.max_format_retries = max_format_retries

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
        input_text = _collect_input_text(alert, context, log_entries, explanation)
        triage_hash = get_triage_prompt_artifact().hash

        # Initial attempt.
        gen = self.llm_client.generate(prompt, model=self.model, json_format=True, prompt_hash=triage_hash)
        raw_text = gen.text

        last_error: str = ""
        for attempt in range(1 + self.max_format_retries):
            try:
                result = _parse_and_validate(raw_text)
                result = _ground_iocs(result, input_text)
                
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
                    gen = self.llm_client.generate(
                        retry_prompt, model=self.model, json_format=True, prompt_hash=retry_hash
                    )
                    raw_text = gen.text

        raise TriageError(
            f"Triage failed after {1 + self.max_format_retries} LLM call(s): "
            f"{last_error}"
        )
