"""Prompt construction for the chain-of-thought triage step.

Builds a structured prompt that walks the LLM through four required
triage stages — relevance indicators, alert history, log correlation,
and IOC extraction — and requests a JSON response matching the
``TriageResult`` Pydantic schema.

Also provides the format-reminder prompt used when the LLM's response
fails JSON/Pydantic validation (up to 2 retries).
"""

from __future__ import annotations

import json
from typing import Optional

from src.models import Alert

from .context_window import CorrelationContext
from .prompt_registry import PromptArtifact, get_prompt_registry

# The exact JSON schema the LLM must produce.  Kept as a constant so that
# both the initial prompt and the retry prompt reference the same schema.
_OUTPUT_SCHEMA = """\
{
  "verdict": "<escalate | monitor | benign | insufficient_data>",
  "confidence": <float 0.0–1.0>,
  "reasoning_steps": ["<concise evidence-based reasoning step>", ...],
  "recommended_actions": ["<recommended next step>", ...],
  "findings": [
    {"statement": "<observation supported by the supplied data>", "evidence_refs": ["<alert.raw_log | alert.full_log | alert.source_ip | context.related_alerts | log_entries[N] | explanation>"]},
    ...
  ],
  "assumptions": ["<anything you relied on that the data does not show>", ...],
  "hypotheses": ["<possible explanation you could not confirm>", ...],
  "extracted_iocs": [
    {"ioc_type": "<ip|domain|url|hash|file_path|username|email|process|port>", "value": "<exact value from data>", "context": "<where it was found>", "basis": "<observed | inferred>"},
    ...
  ]
}"""

# NOTE: the triage and triage-retry prompt bodies now live in
# prompts/triage.yaml and prompts/triage-retry.yaml, loaded via
# PromptRegistry (see get_triage_prompt_artifact / get_retry_prompt_artifact
# below). They were previously inline string constants here; edit the YAML
# artifacts, not this module, to change prompt content.

# ---------------------------------------------------------------------------
# Registry accessors — callers use these to get the prompt artifact (and
# its hash) without changing the str-returning build_*() API.
# ---------------------------------------------------------------------------


def get_triage_prompt_artifact() -> PromptArtifact:
    """Return the current triage prompt artifact from the registry."""
    return get_prompt_registry().get("triage")


def get_retry_prompt_artifact() -> PromptArtifact:
    """Return the current triage-retry prompt artifact from the registry."""
    return get_prompt_registry().get("triage-retry")



def build_triage_prompt(
    alert: Alert,
    context: CorrelationContext,
    log_entries: Optional[list[str]] = None,
    explanation: Optional[dict] = None,
) -> str:
    """Build the full triage prompt from an alert and its correlation context.

    ``log_entries`` accepts additional log lines for the log-correlation
    stage.  If not provided, only the alert's own ``raw_log`` / ``full_log``
    are used.

    Returns the rendered prompt string.  To obtain the prompt hash for LLM
    logging, call ``get_triage_prompt_artifact().hash``.
    """
    host = alert.agent_id or alert.agent_name or "unknown"
    truncated_note = (
        " — older related alerts were dropped to stay within the context budget"
        if context.truncated
        else ""
    )
    related_summary = context.summary_text or "(no related alerts found)"

    raw_log_text = alert.raw_log or "(none)"
    full_log_text = json.dumps(alert.full_log, indent=2, default=str) if alert.full_log else "(none)"
    log_entries_text = "\n".join(log_entries) if log_entries else "(none)"
    
    if explanation:
        narrative = explanation.get("explanation") or explanation.get("narrative") or ""
        attributions = explanation.get("feature_attributions") or []
        attr_lines = []
        for a in attributions:
            name = a.get("feature_name", "?")
            val = a.get("attribution", 0.0)
            sign = "+" if val >= 0 else ""
            attr_lines.append(f"  - {name}={sign}{val:.2f}")
        attr_text = "\n".join(attr_lines) or "  (none)"
        explanation_text = (
            f"## Detection Explanation\n\n"
            f"The ML model flagged this alert for the following reasons:\n\n"
            f"{narrative}\n\n"
            f"Top contributing features:\n{attr_text}\n\n---\n\n"
        )
    else:
        explanation_text = ""


    template = get_triage_prompt_artifact().template
    return template.format(
        severity=alert.severity.value,
        severity_raw=alert.severity_raw if alert.severity_raw is not None else "n/a",
        rule=alert.rule_description or alert.rule_id or "unknown",
        mitre_tactics=", ".join(alert.mitre_tactics) if alert.mitre_tactics else "(none)",
        mitre_techniques=", ".join(alert.mitre_techniques) if alert.mitre_techniques else "(none)",
        source_ip=alert.source_ip or "unknown",
        dest_ip=alert.dest_ip or "unknown",
        user=alert.user or "unknown",
        host=host,
        source=alert.source,
        decoder=alert.decoder or "unknown",
        related_count=len(context.related_alerts),
        truncated_note=truncated_note,
        related_summary=related_summary,
        raw_log=raw_log_text,
        full_log=full_log_text,
        log_entries=log_entries_text,
        output_schema=_OUTPUT_SCHEMA,
        explanation_section=explanation_text,
    )


def build_retry_prompt(raw_response: str, error_message: str) -> str:
    """Build the format-reminder prompt sent after a validation failure.

    Returns the rendered prompt string.  To obtain the prompt hash for LLM
    logging, call ``get_retry_prompt_artifact().hash``.
    """
    template = get_retry_prompt_artifact().template
    return template.format(
        raw_response=raw_response,
        error_message=error_message,
        output_schema=_OUTPUT_SCHEMA,
    )