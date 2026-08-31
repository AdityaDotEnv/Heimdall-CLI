"""Milestone 4 — LLM Reasoning Layer.

This starts with cross-alert correlation: before an alert reaches the LLM
for triage, `ContextWindow` pulls in recent related alerts (same source
IP, user, or host) and summarises them into a bounded prompt budget, so
the model can reason about attack *chains* rather than isolated events.
`CampaignCorrelator` wires that context into a prompt, calls the local
Ollama model, and parses the verdict into a `CampaignCorrelation`.
"""

from .campaign_correlator import CampaignCorrelationError, CampaignCorrelator, parse_campaign_response
from .context_window import ContextWindow, CorrelationContext, RelatedAlert
from .ollama_client import OllamaClient
from .prompts import CAMPAIGN_QUESTION, build_campaign_prompt

__all__ = [
    "ContextWindow",
    "CorrelationContext",
    "RelatedAlert",
    "CampaignCorrelator",
    "CampaignCorrelationError",
    "parse_campaign_response",
    "OllamaClient",
    "build_campaign_prompt",
    "CAMPAIGN_QUESTION",
]
