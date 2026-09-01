"""AntaresClient — the Antares-350M vulnerability-localization agent loop.

Antares-350M is not a generic text-in/text-out model: it's trained on
multi-turn agent trajectories where it reasons in `<think>` blocks and
issues one `<tool_call>` per turn against a `terminal` tool, until it
submits a verdict via `submit_vulnerable_files` or
`submit_no_vulnerability_found`. That loop is different enough from a
plain "send a prompt, get a JSON verdict back" call (see
`CampaignCorrelator`) that it's kept as its own class here rather than
folded into `LLMClient.generate()` — this file owns the turn loop, tool
dispatch, and sandboxed command execution; `LLMClient` is only used for
the underlying model calls.
"""

from __future__ import annotations

from typing import Any, Optional, Protocol

from src.models import AntaresResult, AntaresToolCall

from .antares_prompts import (
    ANTARES_SYSTEM_PROMPT,
    ANTARES_TOOLS_SCHEMA,
    build_vulnerability_user_message,
    extract_tool_call,
)
from .llm_client import LLMClient
from .sandbox import SandboxExecutor

# Model card guidance: stop after 15 terminal calls per task. Enforced
# strictly — see `investigate()`.
DEFAULT_MAX_TERMINAL_CALLS = 15

# If the model fails to produce a parseable <tool_call> this many turns in
# a row, give up rather than loop forever feeding it the same nudge.
_MAX_CONSECUTIVE_MALFORMED = 3


class AntaresConfigError(RuntimeError):
    """Raised when AntaresClient is missing configuration it needs to run
    (most commonly: no tokenizer available for the chat template)."""


class ChatTemplateTokenizer(Protocol):
    """Structural type for what AntaresClient needs from a tokenizer — any
    object with this method works, whether it's a real
    `transformers.PreTrainedTokenizer` or a test double."""

    def apply_chat_template(
        self,
        messages: list[dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        add_generation_prompt: bool = True,
        tokenize: bool = False,
    ) -> str: ...


def load_tokenizer(tokenizer_path: str) -> ChatTemplateTokenizer:
    """Load Antares' tokenizer from a local directory for
    `tokenizer.apply_chat_template()`. Only the tokenizer files are needed
    here (no model weights), but Antares-350M is gated on Hugging Face
    (`fdtn-ai/antares-350m`), so this takes a local path rather than a repo
    id — see docs/install.md for how to obtain it."""
    if not tokenizer_path:
        raise AntaresConfigError(
            "No Antares tokenizer available: pass `tokenizer=` to AntaresClient explicitly, or set "
            "ANTARES_TOKENIZER_PATH to a local directory containing the model's tokenizer files "
            "(tokenizer.json, tokenizer_config.json, ...). Antares-350M is gated on Hugging Face "
            "(fdtn-ai/antares-350m) — see docs/install.md for how to request access and download it."
        )
    try:
        from transformers import AutoTokenizer
    except ImportError as exc:
        raise AntaresConfigError(
            "The `transformers` package is required to build Antares' chat template via "
            "tokenizer.apply_chat_template(). Install it with `pip install transformers`."
        ) from exc
    return AutoTokenizer.from_pretrained(tokenizer_path)


class AntaresClient:
    """Runs the Antares-350M agent loop: prompts the model via its own
    chat template, dispatches `terminal` tool calls to a sandboxed
    executor, and continues until the model submits a verdict or a safety
    limit is hit."""

    def __init__(
        self,
        llm_client: LLMClient,
        model: str,
        sandbox: SandboxExecutor,
        tokenizer: Optional[ChatTemplateTokenizer] = None,
        tokenizer_path: str = "",
        max_terminal_calls: int = DEFAULT_MAX_TERMINAL_CALLS,
        timeout: Optional[float] = None,
        max_turns: Optional[int] = None,
    ) -> None:
        self.llm = llm_client
        self.model = model
        self.sandbox = sandbox
        self._tokenizer = tokenizer
        self._tokenizer_path = tokenizer_path
        self.max_terminal_calls = max_terminal_calls
        self.timeout = timeout
        # Independent safety net so a model that never calls `terminal` at
        # all (e.g. it only ever emits unknown tool names) still can't loop
        # forever — bounds total turns regardless of terminal-call count.
        self.max_turns = max_turns or max(30, max_terminal_calls * 2)

    @property
    def tokenizer(self) -> ChatTemplateTokenizer:
        if self._tokenizer is None:
            self._tokenizer = load_tokenizer(self._tokenizer_path)
        return self._tokenizer

    def investigate(self, cwe_id: str, description: str) -> AntaresResult:
        """Run the agent loop for one CWE against the sandboxed repository,
        returning the final verdict (or why the loop stopped without one)."""
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": ANTARES_SYSTEM_PROMPT},
            {"role": "user", "content": build_vulnerability_user_message(cwe_id, description)},
        ]

        tool_call_log: list[AntaresToolCall] = []
        terminal_calls = 0
        consecutive_malformed = 0

        for _turn in range(self.max_turns):
            prompt = self.tokenizer.apply_chat_template(
                messages, tools=ANTARES_TOOLS_SCHEMA, add_generation_prompt=True, tokenize=False
            )
            generation = self.llm.generate(prompt, model=self.model, json_format=False, raw=True, timeout=self.timeout)
            text = generation.text
            messages.append({"role": "assistant", "content": text})

            call = extract_tool_call(text)
            if call is None:
                consecutive_malformed += 1
                if consecutive_malformed >= _MAX_CONSECUTIVE_MALFORMED:
                    return self._result(cwe_id, "malformed_output", terminal_calls, tool_call_log)
                messages.append(
                    {
                        "role": "tool",
                        "content": "<tool_response>No valid <tool_call> found. Respond with exactly one "
                        "<tool_call>{...}</tool_call> block.</tool_response>",
                    }
                )
                continue
            consecutive_malformed = 0

            name = call.get("name")
            arguments = call.get("arguments") or {}

            if name == "submit_vulnerable_files":
                return self._result(
                    cwe_id,
                    "submitted_vulnerable",
                    terminal_calls,
                    tool_call_log,
                    vulnerable_files=list(arguments.get("files", [])),
                    reasoning=arguments.get("reasoning"),
                )
            if name == "submit_no_vulnerability_found":
                return self._result(
                    cwe_id,
                    "submitted_no_vulnerability",
                    terminal_calls,
                    tool_call_log,
                    reasoning=arguments.get("reasoning"),
                )
            if name == "terminal":
                if terminal_calls >= self.max_terminal_calls:
                    # Refuse to execute — the budget is enforced by never
                    # running another command, not just by stopping the
                    # loop — but give the model one more turn to submit
                    # instead of terminating mid-conversation.
                    messages.append(
                        {
                            "role": "tool",
                            "content": f"<tool_response>Terminal call budget exhausted "
                            f"({self.max_terminal_calls}/{self.max_terminal_calls}). You must call "
                            "submit_vulnerable_files or submit_no_vulnerability_found now.</tool_response>",
                        }
                    )
                    continue
                command = arguments.get("command", "")
                result = self.sandbox.run(command)
                terminal_calls += 1
                if result.allowed:
                    output = result.stdout
                    if result.exit_code not in (0, None):
                        output = f"(exit code {result.exit_code})\n{result.stdout}\n{result.stderr}".strip()
                else:
                    output = f"ERROR: {result.rejected_reason}"
                tool_call_log.append(
                    AntaresToolCall(
                        command=command,
                        exit_code=result.exit_code,
                        output=output,
                        rejected_reason=result.rejected_reason,
                    )
                )
                messages.append({"role": "tool", "content": f"<tool_response>{output}</tool_response>"})
                continue

            messages.append(
                {
                    "role": "tool",
                    "content": f"<tool_response>Unknown tool '{name}'. Available tools: terminal, "
                    "submit_vulnerable_files, submit_no_vulnerability_found.</tool_response>",
                }
            )

        reason = "max_calls_exceeded" if terminal_calls >= self.max_terminal_calls else "max_turns_exceeded"
        return self._result(cwe_id, reason, terminal_calls, tool_call_log)

    def _result(
        self,
        cwe_id: str,
        terminated_reason: str,
        terminal_calls: int,
        tool_calls: list[AntaresToolCall],
        vulnerable_files: Optional[list[str]] = None,
        reasoning: Optional[str] = None,
    ) -> AntaresResult:
        return AntaresResult(
            cwe_id=cwe_id,
            vulnerable_files=vulnerable_files or [],
            reasoning=reasoning,
            terminated_reason=terminated_reason,
            terminal_calls_used=terminal_calls,
            tool_calls=tool_calls,
            model_name=self.model,
        )
