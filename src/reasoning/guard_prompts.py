"""Prompt construction for the hallucination guard's secondary-validation
step (issue 18, AC: "Secondary LLM validation: pass LLM reasoning to
Llama 3.3 for confirmation").

This is deliberately independent of ``triage_prompts.py``: the secondary
model is not re-doing the four-stage triage, it is being handed the
*outcome* of two independent classifiers (the primary LLM and the
CNN/LSTM detection layer) that disagree, and asked to arbitrate.
"""

from __future__ import annotations

from src.models import Alert
from src.models.threat_classification import ModelFamily
from src.models.triage_result import TriageResult

from .prompt_registry import PromptArtifact, get_prompt_registry

_OUTPUT_SCHEMA = """\
{
  "verdict": "<agrees_with_llm | agrees_with_ml | inconclusive>",
  "confidence": <float 0.0-1.0>,
  "reasoning": "<short justification grounded only in the data below>"
}"""

# NOTE: the secondary-validation prompt body now lives in
# prompts/secondary-validation.yaml, loaded via PromptRegistry (see
# get_secondary_validation_prompt_artifact below). It was previously an
# inline string constant here; edit the YAML artifact, not this module,
# to change prompt content.


def get_secondary_validation_prompt_artifact() -> PromptArtifact:
    """Return the current secondary-validation prompt artifact from the registry."""
    return get_prompt_registry().get("secondary-validation")


def build_secondary_validation_prompt(
    alert: Alert,
    triage_result: TriageResult,
    ml_model_family: ModelFamily,
    ml_predicted_class: str,
    ml_confidence: float,
) -> str:
    """Build the arbitration prompt sent to the secondary validator model.

    Returns the rendered prompt string.  To obtain the prompt hash for LLM
    logging, call ``get_secondary_validation_prompt_artifact().hash``.
    """
    host = alert.agent_id or alert.agent_name or "unknown"
    llm_reasoning = (
        "\n".join(f"- {step}" for step in triage_result.reasoning_steps)
        if triage_result.reasoning_steps
        else "(none provided)"
    )

    template = get_secondary_validation_prompt_artifact().template
    return template.format(
        severity=alert.severity.value,
        rule=alert.rule_description or alert.rule_id or "unknown",
        source_ip=alert.source_ip or "unknown",
        dest_ip=alert.dest_ip or "unknown",
        user=alert.user or "unknown",
        host=host,
        llm_verdict=triage_result.verdict.value,
        llm_confidence=triage_result.confidence,
        llm_reasoning=llm_reasoning,
        ml_model_family=ml_model_family.value,
        ml_predicted_class=ml_predicted_class,
        ml_confidence=ml_confidence,
        output_schema=_OUTPUT_SCHEMA,
    )