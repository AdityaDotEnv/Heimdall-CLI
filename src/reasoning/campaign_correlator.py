"""CampaignCorrelator — the cross-alert correlation step of the LLM
reasoning layer.

Builds correlation context for an alert (`ContextWindow`), prompts the
local Ollama model with the campaign-correlation question, and parses the
model's JSON verdict into a `CampaignCorrelation`.
"""

from __future__ import annotations

import json
import re
from typing import Iterable, Optional

from src.models import Alert, CampaignCorrelation
from src.wazuh.storage import AlertStore

from .context_window import ContextWindow
from .ollama_client import OllamaClient
from .prompts import build_campaign_prompt, get_campaign_prompt_artifact

# Strips ```json ... ``` / ``` ... ``` fences some models wrap JSON in
# despite being asked for raw JSON.
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


class CampaignCorrelationError(RuntimeError):
    """Raised when the LLM's response can't be parsed into a CampaignCorrelation."""


def parse_campaign_response(
    response_text: str,
    alert_id: str,
    known_related_ids: Optional[Iterable[str]] = None,
    model_name: Optional[str] = None,
) -> CampaignCorrelation:
    """Parse the LLM's raw response text into a CampaignCorrelation.

    `known_related_ids`, if given, is used to drop any alert IDs the model
    hallucinated that weren't actually in its context window — the model
    only gets alert IDs, never the ability to invent legitimate ones.
    """
    cleaned = _CODE_FENCE_RE.sub("", response_text.strip()).strip()

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise CampaignCorrelationError(f"Could not parse LLM response as JSON: {exc}\nRaw response: {response_text}") from None

    if not isinstance(data, dict) or "campaign_flag" not in data:
        raise CampaignCorrelationError(f"LLM response missing required 'campaign_flag' field: {data}")

    related_ids = data.get("related_alert_ids") or []
    if not isinstance(related_ids, list):
        raise CampaignCorrelationError(f"'related_alert_ids' was not a list: {related_ids!r}")

    if known_related_ids is not None:
        known = set(known_related_ids)
        related_ids = [rid for rid in related_ids if rid in known]

    return CampaignCorrelation(
        alert_id=alert_id,
        campaign_flag=bool(data["campaign_flag"]),
        related_alert_ids=related_ids,
        reasoning=data.get("reasoning"),
        model_name=model_name,
    )


class CampaignCorrelator:
    """Coordinates correlation context, prompting, and response parsing for
    the cross-alert campaign-correlation question."""

    def __init__(
        self,
        store: AlertStore,
        llm_client: OllamaClient,
        context_window: Optional[ContextWindow] = None,
    ) -> None:
        self.store = store
        self.llm = llm_client
        self.context_window = context_window or ContextWindow(store)

    def correlate(self, alert: Alert) -> CampaignCorrelation:
        context = self.context_window.build(alert)
        prompt = build_campaign_prompt(alert, context)
        campaign_hash = get_campaign_prompt_artifact().hash
        response_text = self.llm.generate(prompt, prompt_hash=campaign_hash)

        known_ids = {related.alert.id for related in context.related_alerts}
        result = parse_campaign_response(
            response_text,
            alert_id=alert.id,
            known_related_ids=known_ids,
            model_name=self.llm.model,
        )
        result.context_alert_count = len(context.related_alerts)
        return result
