"""OllamaClient — single-model convenience wrapper around LLMClient.

Kept for call sites bound to one model for their lifetime (e.g.
`CampaignCorrelator`, which only ever talks to the primary reasoning
model). New code that needs to pick a model per call — such as switching
between the `primary` and `validator` roles defined in Settings — should
use `LLMClient` directly instead.

Preserves retry-free, single-shot behaviour by default (`max_retries=0`)
so existing call sites see no change in behaviour from before `LLMClient`
existed; pass `max_retries=` to opt into retries.
"""

from __future__ import annotations

from typing import Optional

import requests

from .llm_client import LLMClient, LLMClientError

# Backwards-compatible alias — pre-LLMClient code raised/caught OllamaError.
OllamaError = LLMClientError


class OllamaClient:
    """Thin client for calling one fixed, locally-running Ollama model."""

    def __init__(
        self,
        host: str,
        model: str,
        timeout: float = 60.0,
        max_retries: int = 0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.session = session or requests.Session()
        self._client = LLMClient(host=host, timeout=timeout, max_retries=max_retries, session=self.session)

    def generate(self, prompt: str, json_format: bool = True, prompt_hash: Optional[str] = None) -> str:
        """Send `prompt` to the configured model and return its raw response
        text. `json_format=True` sets Ollama's `format: "json"` option, which
        constrains the model to emit valid JSON — used by the campaign
        correlation prompt, which asks for a structured verdict."""
        return self._client.generate(prompt, model=self.model, json_format=json_format, prompt_hash=prompt_hash).text

