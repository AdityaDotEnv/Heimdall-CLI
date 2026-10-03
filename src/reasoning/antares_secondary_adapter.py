"""AntaresSecondaryAdapter — wraps AntaresClient for use as a secondary validator.

Antares-350M was designed for CWE hunting via a sandboxed terminal agent loop.
This adapter repurposes that loop for triage validation: it feeds the
``guard_prompts.build_secondary_validation_prompt`` text as the user message,
lets Antares reason step-by-step (terminal tool calls are allowed but produce
no useful output in this context, so the loop typically finishes in 1–2 turns),
and parses the final JSON verdict into a ``SecondaryValidation`` object.

The adapter is intentionally stateless: a new instance wraps a shared
``AntaresClient``, so callers can create it per-check without overhead.
"""

from __future__ import annotations

import json
import logging
import re
from typing import TYPE_CHECKING, Any, Optional

from src.models.conflict import SecondaryValidation, SecondaryValidationVerdict

if TYPE_CHECKING:
    from src.reasoning.antares_client import AntaresClient

logger = logging.getLogger(__name__)

_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)

_VERDICT_MAP: dict[str, SecondaryValidationVerdict] = {
    "agrees_with_llm": SecondaryValidationVerdict.AGREES_WITH_LLM,
    "agrees_with_ml": SecondaryValidationVerdict.AGREES_WITH_ML,
    "inconclusive": SecondaryValidationVerdict.INCONCLUSIVE,
}

# Antares system prompt for the secondary-validation role.
# Kept minimal — it must produce JSON, not run terminal commands.
_SECONDARY_SYSTEM_PROMPT = (
    "You are a secondary security analyst reviewing a triage conflict. "
    "Respond with a single JSON object: "
    '{\"verdict\": \"agrees_with_llm\"|\"agrees_with_ml\"|\"inconclusive\", '
    '"confidence\": 0.0–1.0, "reasoning\": \"<one sentence>\"}. '
    "Do not call any tools. Do not add prose outside the JSON object."
)


class AntaresSecondaryAdapter:
    """Adapts ``AntaresClient`` to the secondary-validator duck-type interface.

    Usage::

        adapter = AntaresSecondaryAdapter(antares_client)
        result: SecondaryValidation | None = adapter.validate(prompt_text)
    """

    def __init__(self, antares_client: "AntaresClient") -> None:
        self._client = antares_client

    def validate(self, prompt: str) -> Optional[SecondaryValidation]:
        """Run the Antares agent loop on *prompt* and parse a SecondaryValidation.

        Returns ``None`` on any failure (tokenizer unavailable, timeout,
        malformed JSON) — the caller must treat ``None`` as "no opinion".
        """
        try:
            tokenizer = self._client.tokenizer  # may raise if path unset
        except Exception as exc:
            logger.warning("antares_secondary: tokenizer unavailable: %s", exc)
            return None

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _SECONDARY_SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ]

        try:
            formatted = tokenizer.apply_chat_template(
                messages,
                tools=None,
                add_generation_prompt=True,
                tokenize=False,
            )
            gen = self._client.llm.generate(
                formatted,
                model=self._client.model,
                json_format=False,
                raw=True,
                timeout=self._client.timeout,
            )
        except Exception as exc:
            logger.warning("antares_secondary: generation failed: %s", exc)
            return None

        text = gen.text
        # Strip code fences if present
        cleaned = _CODE_FENCE_RE.sub(r"\1", text.strip()).strip()
        # Find the first JSON object in the output
        brace_start = cleaned.find("{")
        brace_end = cleaned.rfind("}") + 1
        if brace_start == -1 or brace_end == 0:
            logger.warning("antares_secondary: no JSON object found in output")
            return None

        try:
            data = json.loads(cleaned[brace_start:brace_end])
            verdict_raw = str(data.get("verdict", "")).strip().lower()
            verdict = _VERDICT_MAP.get(verdict_raw, SecondaryValidationVerdict.INCONCLUSIVE)
            confidence = float(data.get("confidence", 0.5))
            confidence = max(0.0, min(1.0, confidence))
            reasoning = str(data.get("reasoning", ""))
            return SecondaryValidation(
                model_name=self._client.model,
                verdict=verdict,
                confidence=confidence,
                reasoning=reasoning,
            )
        except (json.JSONDecodeError, KeyError, ValueError, TypeError) as exc:
            logger.warning("antares_secondary: failed to parse output: %s", exc)
            return None
