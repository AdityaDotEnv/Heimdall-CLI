"""OllamaClient — thin client around the local Ollama `/api/generate` endpoint.

Mirrors the style of `src.wazuh.client.WazuhClient` / `src.threat_intel.client.TIClient`:
a plain `requests.Session`-based client with an injectable session for testing.
"""

from __future__ import annotations

from typing import Optional

import requests


class OllamaError(RuntimeError):
    """Raised when the Ollama API call fails or returns an unusable response."""


class OllamaClient:
    """Thin client for calling a locally-running Ollama model."""

    def __init__(
        self,
        host: str,
        model: str,
        timeout: float = 60.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.session = session or requests.Session()

    def generate(self, prompt: str, json_format: bool = True) -> str:
        """Send `prompt` to the configured model and return its raw response
        text. `json_format=True` sets Ollama's `format: "json"` option, which
        constrains the model to emit valid JSON — used by the campaign
        correlation prompt, which asks for a structured verdict."""
        payload: dict = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
        }
        if json_format:
            payload["format"] = "json"

        try:
            resp = self.session.post(f"{self.host}/api/generate", json=payload, timeout=self.timeout)
        except requests.RequestException as exc:
            raise OllamaError(f"Ollama request failed: {exc}") from None

        if resp.status_code != 200:
            raise OllamaError(f"Ollama returned {resp.status_code}: {resp.text}")

        try:
            data = resp.json()
        except ValueError as exc:
            raise OllamaError(f"Ollama response was not valid JSON: {exc}") from None

        response_text = data.get("response")
        if not response_text:
            raise OllamaError(f"Ollama response had no 'response' field: {data}")
        return response_text
