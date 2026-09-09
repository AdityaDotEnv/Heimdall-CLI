"""Prompt construction for the cross-alert correlation step.

Extends the base triage prompt with the alert's recent related history
(from `ContextWindow`) and asks the model to judge whether the sequence
looks like a single coordinated campaign.
"""

from __future__ import annotations

from src.models import Alert

from .context_window import CorrelationContext
from .prompt_registry import PromptArtifact, get_prompt_registry

CAMPAIGN_QUESTION = "Given these related alerts, does this indicate a campaign?"

_PROMPT_TEMPLATE = """You are a Tier 1 SOC analyst assistant. Below is a security alert, \
followed by recent related alerts (same source IP, user, or host) that may be part of the \
same attack chain.

## Current alert
id: {alert_id}
timestamp: {alert_ts}
severity: {alert_severity}
rule: {alert_rule}
source_ip: {alert_source_ip}
user: {alert_user}
host: {alert_host}

## Related alerts ({related_count}, oldest first){truncated_note}
{related_summary}

{campaign_question}

Respond with ONLY a JSON object, no other text, in this exact shape:
{{"campaign_flag": <true or false>, "related_alert_ids": [<ids of the related alerts that are \
part of the same campaign, if any>], "reasoning": "<one or two sentence justification>"}}
"""


def get_campaign_prompt_artifact() -> PromptArtifact:
    """Return the current campaign prompt artifact from the registry."""
    return get_prompt_registry().get("campaign")


def build_campaign_prompt(alert: Alert, context: CorrelationContext) -> str:
    """Build the LLM prompt for the campaign-correlation question, embedding
    the alert and its summarised correlation context.

    Returns the rendered prompt string.  To obtain the prompt hash for LLM
    logging, call ``get_campaign_prompt_artifact().hash``.
    """
    truncated_note = (
        " — older related alerts were dropped to stay within the context budget"
        if context.truncated
        else ""
    )
    related_summary = context.summary_text or "(no related alerts found)"

    template = get_campaign_prompt_artifact().template
    return template.format(
        alert_id=alert.id,
        alert_ts=alert.ts.isoformat(),
        alert_severity=alert.severity.value,
        alert_rule=alert.rule_description or alert.rule_id or "unknown",
        alert_source_ip=alert.source_ip or "unknown",
        alert_user=alert.user or "unknown",
        alert_host=alert.agent_id or alert.agent_name or "unknown",
        related_count=len(context.related_alerts),
        truncated_note=truncated_note,
        related_summary=related_summary,
        campaign_question=CAMPAIGN_QUESTION,
    )
