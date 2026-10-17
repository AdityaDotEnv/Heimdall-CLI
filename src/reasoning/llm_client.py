"""LLMClient — requests-based client for a local Ollama server.

Unlike `OllamaClient` (bound to one model for its lifetime), `LLMClient`
takes the model per call. That's what lets a single client serve both LLM
reasoning-layer roles defined in Settings — `llm_primary_model` (general
reasoning/triage) and `llm_validator_model` (Antares, vulnerability
localization) — without constructing a separate client per model.

Adds retry-with-backoff and per-request token-usage logging on top of the
plain Ollama HTTP call, for the resilience and cost/resource-tracking
requirements of the LLM reasoning layer.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import requests

logger = logging.getLogger(__name__)

# Status codes worth retrying: transient/server-side failures. 4xx (other
# than 408/429) means the request itself was malformed or the model name
# is wrong — retrying would just fail the same way again, so those raise
# immediately instead of burning the retry budget.
_RETRYABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}


class LLMClientError(RuntimeError):
    """Raised when an LLM request fails after retries are exhausted, or
    returns a response that can't be used."""


class LLMTimeoutError(LLMClientError):
    """The model did not answer within the timeout (after retries)."""


@dataclass
class GenerationResult:
    """The result of one `LLMClient.generate()` call, including the token
    accounting Ollama reports back (used for cost/resource tracking)."""

    text: str
    model: str
    prompt_tokens: Optional[int]
    completion_tokens: Optional[int]
    total_tokens: Optional[int]
    duration_seconds: float
    retries: int
    # SHA-256 hex digest of the registered prompt artifact used for this call,
    # or None when the call was made with an ad-hoc/unregistered prompt.
    prompt_hash: Optional[str] = None


class LLMClient:
    """Thin client for calling models served by a local Ollama daemon, with
    retry/backoff and structured token-usage logging."""

    def __init__(
        self,
        host: str,
        timeout: float = 60.0,
        max_retries: int = 3,
        retry_backoff_seconds: float = 1.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_backoff_seconds = retry_backoff_seconds
        self.session = session or requests.Session()

    def generate(
        self,
        prompt: str,
        model: str,
        timeout: Optional[float] = None,
        max_retries: Optional[int] = None,
        json_format: bool = True,
        raw: bool = False,
        prompt_hash: Optional[str] = None,
        options: Optional[dict] = None,
    ) -> GenerationResult:
        """Call `model` with `prompt` and return its response plus token
        accounting.

        `json_format=True` sets Ollama's `format: "json"` option (constrains
        output to valid JSON — used by prompts that ask for a structured
        verdict). `raw=True` sets Ollama's `raw: true` option, which skips
        Ollama's own prompt templating; use this when the caller has already
        rendered the full prompt itself (e.g. `AntaresClient` via
        `tokenizer.apply_chat_template`) and templating it again would be
        wrong.

        `timeout` / `max_retries` override the client's defaults for this
        call only — useful when one model (e.g. a 350M validator) should
        respond faster than another.

        `options` is passed through as Ollama's ``options`` object, e.g.
        ``{"temperature": 0, "seed": 42}`` for reproducible evaluation runs.
        """
        effective_timeout = timeout if timeout is not None else self.timeout
        effective_max_retries = max_retries if max_retries is not None else self.max_retries

        payload: dict = {"model": model, "prompt": prompt, "stream": False}
        if json_format:
            payload["format"] = "json"
        if raw:
            payload["raw"] = True
        if options:
            payload["options"] = dict(options)

        start = time.monotonic()
        last_error: str = "unknown error"

        for attempt in range(effective_max_retries + 1):
            try:
                resp = self.session.post(f"{self.host}/api/generate", json=payload, timeout=effective_timeout)
            except requests.RequestException as exc:
                last_error = f"request failed: {exc}"
                if attempt < effective_max_retries:
                    self._sleep_before_retry(attempt, model)
                    continue
                error_cls = LLMTimeoutError if isinstance(exc, requests.Timeout) else LLMClientError
                raise error_cls(
                    f"LLM request to '{model}' failed after {attempt + 1} attempt(s): {exc}"
                ) from None

            if resp.status_code != 200:
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < effective_max_retries:
                    last_error = f"{resp.status_code}: {resp.text}"
                    self._sleep_before_retry(attempt, model)
                    continue
                raise LLMClientError(f"LLM server returned {resp.status_code} for model '{model}': {resp.text}")

            try:
                data = resp.json()
            except ValueError as exc:
                raise LLMClientError(f"LLM response for model '{model}' was not valid JSON: {exc}") from None

            response_text = data.get("response")
            if not response_text:
                raise LLMClientError(f"LLM response for model '{model}' had no 'response' field: {data}")

            duration = time.monotonic() - start
            prompt_tokens = data.get("prompt_eval_count")
            completion_tokens = data.get("eval_count")
            total_tokens = (
                prompt_tokens + completion_tokens
                if prompt_tokens is not None and completion_tokens is not None
                else None
            )

            # One structured line per request — source for cost/resource
            # tracking and prompt reproducibility (AC: "Log token usage per
            # request", "Hash each prompt and log the hash alongside every
            # LLM call").
            logger.info(
                "llm_request model=%s prompt_tokens=%s completion_tokens=%s total_tokens=%s "
                "duration_s=%.2f retries=%d prompt_hash=%s",
                model,
                prompt_tokens,
                completion_tokens,
                total_tokens,
                duration,
                attempt,
                prompt_hash,
            )

            return GenerationResult(
                text=response_text,
                model=model,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                duration_seconds=duration,
                retries=attempt,
                prompt_hash=prompt_hash,
            )

        # Unreachable — the loop above always returns or raises — but keeps
        # this fail loudly instead of silently returning None if that ever
        # changes.
        raise LLMClientError(f"LLM request to '{model}' failed: {last_error}")

    def _sleep_before_retry(self, attempt: int, model: str) -> None:
        delay = self.retry_backoff_seconds * (2**attempt)
        logger.warning("llm_request_retry model=%s attempt=%d delay_s=%.1f", model, attempt + 1, delay)
        time.sleep(delay)
