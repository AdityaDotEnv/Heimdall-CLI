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
  "extracted_iocs": [
    {"ioc_type": "<ip|domain|url|hash|file_path|username|email>", "value": "<exact value from data>", "context": "<where it was found>"},
    ...
  ]
}"""

_TRIAGE_PROMPT_TEMPLATE = """\
You are a Tier 1 SOC analyst assistant performing structured alert triage.

Analyse the alert below by working through the following four stages in order. \
After completing all four stages, produce a single JSON verdict.

---

## Stage 1 — Relevance Indicators

Evaluate how relevant and significant this alert is based on the available fields:

- Severity: {severity} (raw: {severity_raw})
- Rule: {rule}
- MITRE ATT&CK tactics: {mitre_tactics}
- MITRE ATT&CK techniques: {mitre_techniques}
- Source IP: {source_ip}
- Destination IP: {dest_ip}
- User: {user}
- Host: {host}
- Source: {source}
- Decoder: {decoder}

Consider whether the alert involves privileged accounts, critical assets, \
known-dangerous rule categories, or high-severity indicators.

---

## Stage 2 — Alert History

Consider the following recent related alerts (same source IP, user, or host) \
and whether historical context increases or decreases the significance of the \
current alert.

Related alerts ({related_count}, oldest first){truncated_note}:
{related_summary}

Look for:
- Repeated activity from the same source
- Escalating severity over time
- Patterns consistent with multi-stage attacks
- Evidence that this is routine/expected activity

---

## Stage 3 — Log Correlation

Correlate the alert with the available log data below. Look for supporting \
events, temporal relationships, related entities, suspicious sequences, \
contradictory evidence, or evidence that the alert is benign.

### Alert raw log
{raw_log}

### Alert full log (structured)
{full_log}

### Additional correlated log entries
{log_entries}

---

## Stage 4 — IOC Extraction

Identify Indicators of Compromise from the data provided in the previous \
stages. Potential IOC types: IP addresses, domains, URLs, hashes, file paths, \
usernames, email addresses.

CRITICAL RULE: Only report an IOC when its value is explicitly present in \
the supplied alert, alert history, or log data. Never invent, infer, \
fabricate, or complete an IOC. If no IOCs are present, return an empty list.

---

## Output

Produce ONLY a JSON object with no other text, in this exact schema:
{output_schema}

The ``reasoning_steps`` must contain concise, auditable, evidence-based \
summaries of the reasoning used to reach the verdict. For example:
- "Alert involves a privileged account."
- "A related failed-login sequence occurred within the same time window."
- "The source IP is present in the supplied IOC data."

Do not include internal chain-of-thought or private reasoning. Only include \
decision-relevant observations supported by the supplied data.
"""

_RETRY_PROMPT_TEMPLATE = """\
Your previous response could not be parsed as valid JSON matching the \
required schema.

Error: {error_message}

Your raw response was:
{raw_response}

Respond with ONLY a JSON object matching this exact schema — no other text, \
no markdown fences, no commentary:
{output_schema}

Ensure:
- "verdict" is one of: escalate, monitor, benign, insufficient_data
- "confidence" is a float between 0.0 and 1.0
- "reasoning_steps" is a non-empty list of strings
- "recommended_actions" is a non-empty list of strings
- "extracted_iocs" is a list (can be empty) of objects with "ioc_type", \
"value", and optionally "context"
"""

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
