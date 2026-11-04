"""The analyst-facing read-eval-print loop.

Input comes from prompt_toolkit when it is installed and from the stdlib
``input`` (with readline editing, if available) otherwise.  The acceptance
criteria allow either, and the fallback matters: the REPL is the operator's
way into the system, so it should not be the component that refuses to start
because a convenience library is missing.

Handlers are injected rather than imported.  The detection, forensics and
reporting layers need trained artefacts and evidence images that a fresh
checkout does not have, and a chat interface that cannot open without them
would be useless exactly when an operator is trying to diagnose why.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TextIO

from src.cli.intents import Intent, IntentMatch, parse_intent
from src.cli.session import HISTORY_TURNS, Conversation

logger = logging.getLogger(__name__)

BANNER = "Heimdall analyst chat. Ask about alerts and investigations, or /help."
PROMPT = "heimdall> "

HELP_TEXT = """Commands
  /help            show this message
  /clear           forget the conversation so far
  /history         show the turns currently held as context
  /exit, /quit     leave

Ask in plain English, for example
  why was alert-001 flagged?
  list the alerts from today
  run forensics on /evidence/lab.E01
  summarise the report for alert-001"""

# What to say when a question does not clearly map to anything. Asking beats
# guessing: acting on a misread intent costs the analyst more than a
# clarifying question does.
UNKNOWN_REPLY = (
    "I am not sure what you are asking for. I can explain why an alert fired, "
    "list alerts, run forensics on an image, or summarise a report. "
    "Try /help for examples."
)

Handler = Callable[[IntentMatch, Conversation], str]


@dataclass
class CommandResult:
    """Outcome of a slash command."""

    handled: bool
    output: str = ""
    should_exit: bool = False


def default_handlers() -> dict[Intent, Handler]:
    """Placeholder handlers that describe what would happen.

    A REPL with no services wired should still be explorable -- an operator
    can see the routing work before any model or image is available -- so the
    default is an honest description rather than a crash.
    """

    def explain(match: IntentMatch, _: Conversation) -> str:
        target = match.entities.get("alert_id", "the most recent alert")
        return f"[explain_alert] would explain why {target} fired (no explainer wired)."

    def listing(match: IntentMatch, _: Conversation) -> str:
        return "[list_alerts] would list stored alerts (no alert store wired)."

    def forensics(match: IntentMatch, _: Conversation) -> str:
        target = match.entities.get("path", "an evidence image")
        return f"[run_forensics] would run forensics on {target} (no forensics client wired)."

    def summarise(match: IntentMatch, _: Conversation) -> str:
        target = match.entities.get("alert_id", "the latest investigation")
        return f"[summarise_report] would summarise the report for {target} (no report wired)."

    def pending(match: IntentMatch, _: Conversation) -> str:
        return "[list_pending] would list actions waiting for approval (no response gate wired)."

    def approve(match: IntentMatch, _: Conversation) -> str:
        target = match.entities.get("request_id", "the pending action")
        return f"[approve_action] would approve {target} (no response gate wired)."

    def reject(match: IntentMatch, _: Conversation) -> str:
        target = match.entities.get("request_id", "the pending action")
        return f"[reject_action] would reject {target} (no response gate wired)."

    def audit(match: IntentMatch, _: Conversation) -> str:
        target = match.entities.get("alert_id", "this case")
        return f"[show_audit] would show the decision trail for {target} (no audit log wired)."

    return {
        Intent.EXPLAIN_ALERT: explain,
        Intent.LIST_ALERTS: listing,
        Intent.RUN_FORENSICS: forensics,
        Intent.SUMMARISE_REPORT: summarise,
        Intent.LIST_PENDING: pending,
        Intent.APPROVE_ACTION: approve,
        Intent.REJECT_ACTION: reject,
        Intent.SHOW_AUDIT: audit,
    }


class ChatREPL:
    """Route plain-English questions to handlers, keeping recent context."""

    def __init__(
        self,
        handlers: dict[Intent, Handler] | None = None,
        *,
        llm_client: Any = None,
        model: str = "phi4-mini",
        history_turns: int = HISTORY_TURNS,
        use_prompt_toolkit: bool = True,
    ) -> None:
        self.handlers = {**default_handlers(), **(handlers or {})}
        self.llm_client = llm_client
        self.model = model
        self.conversation = Conversation(max_turns=history_turns)
        self.use_prompt_toolkit = use_prompt_toolkit
        self._session: Any = None

    # --- commands --------------------------------------------------------- #

    def handle_command(self, line: str) -> CommandResult:
        """Interpret a slash command. Returns handled=False for ordinary input."""
        stripped = line.strip()
        if not stripped.startswith("/"):
            return CommandResult(handled=False)

        command = stripped.split()[0].lower()
        if command in ("/exit", "/quit"):
            return CommandResult(handled=True, output="Goodbye.", should_exit=True)
        if command == "/help":
            return CommandResult(handled=True, output=HELP_TEXT)
        if command == "/clear":
            self.conversation.clear()
            return CommandResult(handled=True, output="Conversation cleared.")
        if command == "/history":
            turns = self.conversation.turns
            if not turns:
                return CommandResult(handled=True, output="No history yet.")
            lines = [
                f"  {i}. [{t.intent}] {t.question}" for i, t in enumerate(turns, start=1)
            ]
            return CommandResult(
                handled=True,
                output=f"Last {len(turns)} of {self.conversation.max_turns} turns:\n" + "\n".join(lines),
            )
        return CommandResult(handled=True, output=f"Unknown command {command}. Try /help.")

    # --- one turn --------------------------------------------------------- #

    def respond(self, question: str) -> str:
        """Classify one question, dispatch it, and record the exchange."""
        match = parse_intent(question, llm_client=self.llm_client, model=self.model)

        if match.intent is Intent.UNKNOWN:
            answer = UNKNOWN_REPLY
        else:
            handler = self.handlers.get(match.intent)
            if handler is None:
                answer = f"No handler is wired for {match.intent.value}."
            else:
                try:
                    answer = handler(match, self.conversation)
                except Exception as exc:
                    # One failing handler must not end the session; the analyst
                    # can ask something else, or try again.
                    logger.exception("handler for %s failed", match.intent.value)
                    answer = f"That failed: {type(exc).__name__}: {exc}"

        self.conversation.add(question, answer, match.intent.value)
        return answer

    # --- the loop --------------------------------------------------------- #

    def _read(self) -> str:
        import sys

        # prompt_toolkit does not raise on a non-TTY: it warns and then yields
        # empty strings, so piped input would be silently discarded. Detect it
        # up front rather than waiting for an exception that never comes.
        if self.use_prompt_toolkit and not sys.stdin.isatty():
            self.use_prompt_toolkit = False

        if self.use_prompt_toolkit:
            try:
                if self._session is None:
                    from prompt_toolkit import PromptSession
                    from prompt_toolkit.history import InMemoryHistory

                    self._session = PromptSession(history=InMemoryHistory())
                return self._session.prompt(PROMPT)
            except ImportError:
                # Fall back permanently rather than retrying the import per line.
                self.use_prompt_toolkit = False
            except Exception:
                self.use_prompt_toolkit = False
        try:
            import readline  # noqa: F401  -- importing enables line editing
        except ImportError:
            pass
        return input(PROMPT)

    def run(self, *, stream: TextIO | None = None) -> int:
        """Run until /exit, EOF, or interrupt. Returns a process exit code."""
        import sys

        out = stream or sys.stdout
        print(BANNER, file=out)

        while True:
            try:
                line = self._read()
            except (EOFError, KeyboardInterrupt):
                # Ctrl-D and Ctrl-C are how people leave a REPL; neither is an error.
                print("\nGoodbye.", file=out)
                return 0

            if not line.strip():
                continue

            command = self.handle_command(line)
            if command.handled:
                print(command.output, file=out)
                if command.should_exit:
                    return 0
                continue

            print(self.respond(line), file=out)
