"""The Heimdall natural-language SOC analyst (issue #104).

    analyst message
        -> tool routing (phi4-mini, JSON-constrained)
        -> Heimdall tool
        -> grounded answer (phi4-mini)

Two properties matter more than fluency:

**No invented state.** Anything the agent says about this system's alerts,
investigations or health has to come from a tool observation produced in the
same turn. The answering prompt is given the observations and told they are
the only facts it may state; without observations it is told explicitly not to
describe system state at all.

**No silent failure.** A tool that fails says so in the observation, and the
model is instructed to report that rather than paper over it. An unreachable
LLM returns a plain message instead of raising, because the REPL that calls
this must stay usable when the model is down.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from src.cli.session import HISTORY_TURNS, Conversation
from src.soc_agent.prompts import (
    ANSWER_PROMPT,
    NO_TOOL_ANSWER_PROMPT,
    SOC_ANALYST_SYSTEM_PROMPT,
    TOOL_SELECTION_PROMPT,
)
from src.soc_agent.tools import ToolRegistry, ToolResult

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "phi4-mini"
# Enough for a routing decision plus a short analyst answer; the cap exists so
# one runaway generation cannot stall the prompt.
DEFAULT_TIMEOUT_SECONDS = 180.0

LLM_UNAVAILABLE = (
    "The local model is not reachable, so I cannot answer in natural language "
    "right now. Explicit commands still work - try 'help'."
)
NO_LLM_CONFIGURED = (
    "No language model is configured, so natural-language questions are "
    "unavailable. Explicit commands still work - try 'help'."
)


@dataclass
class AgentReply:
    """One agent turn, with the evidence behind it.

    `tool_results` is what makes the no-fabrication rule checkable after the
    fact: a claim about system state with no tool behind it is a bug, and the
    caller can see that here rather than having to trust the prose.
    """

    text: str
    tool_calls: list[str] = field(default_factory=list)
    tool_results: list[ToolResult] = field(default_factory=list)
    used_llm: bool = True

    @property
    def grounded(self) -> bool:
        return any(result.ok for result in self.tool_results)


def _extract_json(text: str) -> dict[str, Any] | None:
    """Best-effort JSON object from a model response.

    `format: json` usually makes this exact, but small models still wrap
    output in prose or fences often enough that failing the whole turn on it
    would be the wrong trade.
    """
    text = (text or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


class SOCAnalystAgent:
    """Conversational SOC analyst backed by a local model and Heimdall tools."""

    def __init__(
        self,
        llm_client: Any = None,
        registry: ToolRegistry | None = None,
        *,
        model: str = DEFAULT_MODEL,
        conversation: Conversation | None = None,
        history_turns: int = HISTORY_TURNS,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        system_prompt: str = SOC_ANALYST_SYSTEM_PROMPT,
    ) -> None:
        self.llm_client = llm_client
        self.registry = registry if registry is not None else ToolRegistry()
        self.model = model
        # `is None`, not `or`: Conversation defines __len__, so an empty one is
        # falsy and `or` would silently discard the caller's bounded instance.
        self.conversation = (
            conversation if conversation is not None else Conversation(max_turns=history_turns)
        )
        self.timeout = timeout
        self.system_prompt = system_prompt

    @property
    def available(self) -> bool:
        return self.llm_client is not None

    # -- LLM plumbing ---------------------------------------------------

    def _generate(self, prompt: str, *, json_format: bool) -> str | None:
        """One model call. Returns None when the model is unreachable."""
        try:
            result = self.llm_client.generate(
                prompt,
                model=self.model,
                json_format=json_format,
                timeout=self.timeout,
            )
        except Exception as exc:
            logger.warning("SOC agent model call failed: %s: %s", type(exc).__name__, exc)
            return None
        return getattr(result, "response", None) or getattr(result, "text", None) or str(result)

    def _history(self) -> str:
        turns = self.conversation.turns
        if not turns:
            return "(this is the first message)"
        return "\n".join(f"Analyst: {t.question}\nHeimdall: {t.answer}" for t in turns)

    # -- tool routing ---------------------------------------------------

    def select_tool(self, question: str) -> tuple[str | None, dict[str, Any]]:
        """Ask the model which tool, if any, this message needs."""
        if len(self.registry) == 0:
            return None, {}

        raw = self._generate(
            TOOL_SELECTION_PROMPT.format(
                tool_catalog=self.registry.catalog(),
                history=self._history(),
                question=question,
            ),
            json_format=True,
        )
        if raw is None:
            return None, {}

        parsed = _extract_json(raw)
        if not parsed:
            logger.debug("tool routing returned unparseable output: %r", raw[:200])
            return None, {}

        name = parsed.get("tool")
        if not name or not isinstance(name, str):
            return None, {}
        if name not in self.registry:
            # A hallucinated tool name is not an instruction to improvise.
            logger.debug("model selected unknown tool %r", name)
            return None, {}

        arguments = parsed.get("arguments") or {}
        return name, (arguments if isinstance(arguments, dict) else {})

    # -- one turn -------------------------------------------------------

    def ask(self, question: str) -> AgentReply:
        """Answer one analyst message, using Heimdall tools where needed."""
        question = (question or "").strip()
        if not question:
            return AgentReply(text="Ask me something about your alerts or investigations.", used_llm=False)
        if not self.available:
            return AgentReply(text=NO_LLM_CONFIGURED, used_llm=False)

        tool_name, arguments = self.select_tool(question)

        tool_results: list[ToolResult] = []
        tool_calls: list[str] = []
        if tool_name is not None:
            result = self.registry.invoke(tool_name, arguments)
            tool_results.append(result)
            rendered = ", ".join(f"{k}={v!r}" for k, v in arguments.items())
            tool_calls.append(f"{tool_name}({rendered})")

        if tool_results:
            observations = "\n".join(r.as_observation() for r in tool_results)
            prompt = ANSWER_PROMPT.format(
                system=self.system_prompt,
                history=self._history(),
                question=question,
                observations=observations,
            )
        else:
            prompt = NO_TOOL_ANSWER_PROMPT.format(
                system=self.system_prompt,
                history=self._history(),
                question=question,
            )

        answer = self._generate(prompt, json_format=False)
        if answer is None:
            # Do not record a failed turn: the next question should not be
            # answered "in the context of" an error message.
            return AgentReply(
                text=LLM_UNAVAILABLE,
                tool_calls=tool_calls,
                tool_results=tool_results,
                used_llm=False,
            )

        answer = answer.strip()
        self.conversation.add(question=question, answer=answer, intent=tool_name or "conversation")
        return AgentReply(
            text=answer,
            tool_calls=tool_calls,
            tool_results=tool_results,
        )

    def reset(self) -> None:
        self.conversation.clear()
