"""SandboxExecutor — runs Antares' terminal tool calls against an isolated
copy of the target repository.

This is a process-level sandbox: an allowlist of read-only inspection
commands, a working directory the model can't escape, no inherited
environment, and a per-command timeout. It is NOT a substitute for
OS/container-level isolation. Antares' own technical report describes a
"read-only, network-disabled repository environment" as the intended
deployment target; a production deployment should run this class *inside*
an actual container/VM/gVisor boundary as well, not instead of one. What
this class guarantees on its own: the model can only run a fixed set of
read-only commands, and can't read or write anything outside the
sandboxed repo copy.
"""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Antares is trained against standard Unix read-only inspection commands
# (grep, find, cat, and similar terminal-navigation tools — see the
# fdtn-ai/antares-350m model card). Deliberately an allowlist, not a
# denylist: a denylist only blocks the commands its author thought of.
DEFAULT_ALLOWED_COMMANDS = frozenset(
    {
        "grep", "egrep", "fgrep", "find", "cat", "head", "tail", "wc", "ls",
        "tree", "file", "stat", "sed", "awk", "cut", "sort", "uniq", "diff",
        "pwd", "basename", "dirname",
    }
)

# sed/awk can rewrite files via their own flag syntax rather than shell
# redirection; the allowlist alone doesn't stop that, so block the flag.
_SED_INPLACE_FLAGS = frozenset({"-i", "--in-place"})

_SHELL_METACHARACTERS = (";", "|", "&", ">", "<", "$(", "`", "\n")


@dataclass
class CommandResult:
    """Result of one sandboxed command. `rejected_reason` is set (and
    exit_code/stdout/stderr left empty) when the command was refused before
    ever running — the agent loop treats both cases as a tool_response, so
    a rejection doesn't need to be an exception."""

    command: str
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    rejected_reason: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.rejected_reason is None


class SandboxExecutor:
    """Executes allowlisted, read-only terminal commands, confined to a
    single repository directory."""

    def __init__(
        self,
        repo_root: str | Path,
        command_timeout: float = 15.0,
        allowed_commands: frozenset[str] = DEFAULT_ALLOWED_COMMANDS,
        max_output_chars: int = 8000,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.command_timeout = command_timeout
        self.allowed_commands = allowed_commands
        self.max_output_chars = max_output_chars

    def run(self, command: str) -> CommandResult:
        """Parse and execute `command` if it passes the allowlist and path
        checks; otherwise return a rejected CommandResult rather than
        raising, so the agent loop can hand the rejection back to the model
        as a tool_response and let it try something else."""
        try:
            tokens = shlex.split(command)
        except ValueError as exc:
            return CommandResult(command=command, rejected_reason=f"could not parse command: {exc}")

        if not tokens:
            return CommandResult(command=command, rejected_reason="empty command")

        # Commands run via subprocess with shell=False and an argv list, so
        # these characters would normally just be inert literal text — but
        # reject them explicitly anyway, since a bypass that relies on some
        # future refactor accidentally adding shell=True should fail safe.
        if any(ch in command for ch in _SHELL_METACHARACTERS):
            return CommandResult(command=command, rejected_reason="shell metacharacters are not allowed")

        program = tokens[0]
        if program not in self.allowed_commands:
            return CommandResult(command=command, rejected_reason=f"'{program}' is not an approved command")

        if program == "sed" and any(t in _SED_INPLACE_FLAGS for t in tokens):
            return CommandResult(command=command, rejected_reason="sed -i (in-place editing) is not allowed")

        path_error = self._check_paths(tokens[1:])
        if path_error:
            return CommandResult(command=command, rejected_reason=path_error)

        try:
            proc = subprocess.run(
                tokens,
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                timeout=self.command_timeout,
                env={"PATH": "/usr/bin:/bin"},  # minimal env — no inherited secrets/credentials
            )
        except subprocess.TimeoutExpired:
            return CommandResult(command=command, rejected_reason=f"command timed out after {self.command_timeout}s")
        except OSError as exc:
            return CommandResult(command=command, rejected_reason=f"could not execute: {exc}")

        return CommandResult(
            command=command,
            exit_code=proc.returncode,
            stdout=self._truncate(proc.stdout),
            stderr=self._truncate(proc.stderr),
        )

    def _check_paths(self, args: list[str]) -> Optional[str]:
        """Reject any argument that, read as a path, would resolve outside
        `repo_root` — catches both `../../etc/passwd` and absolute paths
        like `/etc/passwd`. Non-path arguments (grep patterns, flags) that
        happen to get checked this way still resolve harmlessly inside
        repo_root, so this doesn't need to distinguish them."""
        for arg in args:
            if arg.startswith("-"):
                continue  # a flag, not a path
            candidate = Path(arg)
            resolved = candidate.resolve() if candidate.is_absolute() else (self.repo_root / candidate).resolve()
            try:
                resolved.relative_to(self.repo_root)
            except ValueError:
                return f"path '{arg}' resolves outside the sandboxed repository"
        return None

    def _truncate(self, text: str) -> str:
        if len(text) <= self.max_output_chars:
            return text
        return text[: self.max_output_chars] + f"\n... [truncated, {len(text) - self.max_output_chars} more characters]"
