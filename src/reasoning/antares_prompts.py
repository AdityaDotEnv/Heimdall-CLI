"""Prompt construction and output parsing for the Antares-350M
vulnerability-localization agent.

Antares is not a generic text-in/text-out LLM — it's trained on multi-turn
agent trajectories where a system message defines its role and available
tools, a user message gives it the vulnerability to investigate, and it
responds with `<think>` reasoning followed by a single `<tool_call>` per
turn. This module defines that contract; `AntaresClient`
(antares_client.py) drives the turn loop.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

# System message: defines the agent's role and its one investigation tool,
# plus the two ways it can end the investigation. Kept generic/task-neutral
# here — the CWE-specific vulnerability information goes in the user
# message instead, per the model's expected interaction (system = role,
# user = task).
ANTARES_SYSTEM_PROMPT = """You are a vulnerability-localization agent. Given a description of a \
known vulnerability class, you investigate a target code repository through a read-only terminal \
and determine which files, if any, contain that vulnerability.

You have access to one investigation tool:
- terminal(command): run a single read-only shell inspection command (grep, find, cat, head, tail, \
ls, and similar) against the repository. You cannot write files, execute arbitrary code, or reach \
the network — only read-only inspection commands are available.

Before acting, reason step by step inside <think>...</think>. Then invoke exactly one tool per turn \
using a single <tool_call>{"name": "...", "arguments": {...}}</tool_call> block.

You have a limited number of terminal calls for this task — use them efficiently. Prefer targeted \
searches (grep for the vulnerable pattern, find for likely filenames) over broad, unfocused \
exploration.

When you have enough evidence, stop investigating and call exactly one of:
- submit_vulnerable_files(files: list[str], reasoning: str) — if you found file(s) containing the \
described vulnerability
- submit_no_vulnerability_found(reasoning: str) — if your investigation found no evidence of it
"""

ANTARES_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "terminal",
            "description": "Run a single read-only shell inspection command against the repository.",
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string", "description": "The shell command to run"}},
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_vulnerable_files",
            "description": "Submit the final list of files believed to contain the described vulnerability.",
            "parameters": {
                "type": "object",
                "properties": {
                    "files": {"type": "array", "items": {"type": "string"}},
                    "reasoning": {"type": "string"},
                },
                "required": ["files"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_no_vulnerability_found",
            "description": "Submit that the investigation found no evidence of the described vulnerability.",
            "parameters": {
                "type": "object",
                "properties": {"reasoning": {"type": "string"}},
                "required": [],
            },
        },
    },
]

_THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)
_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL)


def build_vulnerability_user_message(cwe_id: str, description: str) -> str:
    """Build the user message carrying the vulnerability to investigate —
    a CWE identifier and its category description, per the model's
    expected input (system = role, user = task)."""
    return (
        f"CWE: {cwe_id}\n"
        f"Description: {description}\n\n"
        "Investigate the repository and determine which files, if any, contain this vulnerability."
    )


def extract_think(text: str) -> Optional[str]:
    """Return the contents of the first <think>...</think> block, if any."""
    match = _THINK_RE.search(text)
    return match.group(1).strip() if match else None


def extract_tool_call(text: str) -> Optional[dict[str, Any]]:
    """Parse the first <tool_call>{...}</tool_call> block into a dict, or
    return None if the model's output doesn't contain a well-formed one."""
    match = _TOOL_CALL_RE.search(text)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict) or "name" not in parsed:
        return None
    return parsed
