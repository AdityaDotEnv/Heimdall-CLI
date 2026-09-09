"""Milestone 4 — LLM Reasoning Layer.

Cross-alert correlation: before an alert reaches the LLM for triage,
`ContextWindow` pulls in recent related alerts (same source IP, user, or
host) and summarises them into a bounded prompt budget, so the model can
reason about attack *chains* rather than isolated events.
`CampaignCorrelator` wires that context into a prompt, calls the local
Ollama model, and parses the verdict into a `CampaignCorrelation`.

Chain-of-thought triage: `AlertTriager` builds a structured triage prompt
covering relevance indicators, alert history, log correlation, and IOC
extraction, sends it to the local Ollama model, and validates the response
against the `TriageResult` Pydantic schema (with up to 2 format retries).

LLM response validation / hallucination guard: `HallucinationGuard` cross-
checks the primary LLM's triage verdict against the CNN/LSTM detection
layer's classification for the same alert, independently re-checks every
extracted IOC against the source data, and — when either check finds a
problem — asks a secondary validator model to arbitrate. Conflicts are
logged with the full triage prompt/response via `ConflictStore` for audit.

Local LLM client: `LLMClient` is the general-purpose, retry/timeout-aware
client for calling models served by a local Ollama daemon, selecting the
model per call (`Settings.llm_primary_model` for general reasoning,
`Settings.llm_validator_model` — Antares — for vulnerability
localization, `Settings.llm_secondary_validator_model` for hallucination-
guard arbitration). `AntaresClient` drives Antares' own agent loop
(chat-template prompting, `<think>`/`<tool_call>` parsing, sandboxed
terminal execution) on top of `LLMClient`, since that loop doesn't fit the
simple prompt-in/text-out shape `LLMClient.generate()` and
`CampaignCorrelator` use.
"""

from .antares_client import AntaresClient, AntaresConfigError, load_tokenizer
from .antares_prompts import ANTARES_SYSTEM_PROMPT, ANTARES_TOOLS_SCHEMA, build_vulnerability_user_message
from .campaign_correlator import CampaignCorrelationError, CampaignCorrelator, parse_campaign_response
from .conflict_store import ConflictLogRecord, ConflictStore
from .context_window import ContextWindow, CorrelationContext, RelatedAlert
from .guard_prompts import build_secondary_validation_prompt, get_secondary_validation_prompt_artifact
from .hallucination_guard import (
    HallucinationGuard,
    collect_alert_text,
    compare_verdicts,
    find_hallucinated_iocs,
)
from .llm_client import GenerationResult, LLMClient, LLMClientError
from .ollama_client import OllamaClient
from .prompt_registry import (
    PromptArtifact,
    PromptNotFoundError,
    PromptRegistry,
    PromptValidationError,
    PromptVersionError,
    get_prompt_registry,
)
from .prompts import CAMPAIGN_QUESTION, build_campaign_prompt, get_campaign_prompt_artifact
from .sandbox import CommandResult, SandboxExecutor
from .triage import AlertTriager, TriageError
from .triage_prompts import build_retry_prompt, build_triage_prompt, get_retry_prompt_artifact, get_triage_prompt_artifact

__all__ = [
    "AlertTriager",
    "TriageError",
    "build_triage_prompt",
    "build_retry_prompt",
    "get_triage_prompt_artifact",
    "get_retry_prompt_artifact",
    "ContextWindow",
    "CorrelationContext",
    "RelatedAlert",
    "CampaignCorrelator",
    "CampaignCorrelationError",
    "parse_campaign_response",
    "HallucinationGuard",
    "collect_alert_text",
    "compare_verdicts",
    "find_hallucinated_iocs",
    "build_secondary_validation_prompt",
    "get_secondary_validation_prompt_artifact",
    "ConflictStore",
    "ConflictLogRecord",
    "OllamaClient",
    "LLMClient",
    "LLMClientError",
    "GenerationResult",
    "PromptRegistry",
    "PromptArtifact",
    "PromptNotFoundError",
    "PromptVersionError",
    "PromptValidationError",
    "get_prompt_registry",
    "build_campaign_prompt",
    "get_campaign_prompt_artifact",
    "CAMPAIGN_QUESTION",
    "AntaresClient",
    "AntaresConfigError",
    "load_tokenizer",
    "ANTARES_SYSTEM_PROMPT",
    "ANTARES_TOOLS_SCHEMA",
    "build_vulnerability_user_message",
    "SandboxExecutor",
    "CommandResult",
]

