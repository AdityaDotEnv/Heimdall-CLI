"""Central command registry for the Heimdall REPL (issue #154, QoL#3).

The REPL grew as one long ``if cmd == ... elif cmd == ...`` chain in
``agent/__main__.py``. That shape has three costs that showed up in practice:
the help text is written by hand and drifts from what is actually dispatched,
adding a command means editing the parser, and a typo falls through to the
natural-language path where it is answered by a language model instead of
corrected.

So commands are data. A :class:`Command` carries its own name, usage, help and
handler; :class:`CommandRegistry` dispatches and *generates* the help from the
same objects, which is the only way the two stay in agreement.

Two deliberate choices:

**Unknown input still reaches the SOC analyst.** The registry reports that it
does not own a name rather than erroring, so plain-English questions keep
working. But a near-miss on a real command ("alert", "investigte") gets a
did-you-mean, because sending an obvious typo to an LLM wastes a model call and
answers a question nobody asked.

**A command declares what it needs.** ``requires`` names context attributes
that must be present, so an unconfigured subsystem produces "the response layer
is not configured" instead of an ``AttributeError`` traceback.
"""

from __future__ import annotations

import difflib
import logging
from rich.markup import escape
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional, Sequence

logger = logging.getLogger(__name__)

#: Display order of the help groups. Named here rather than sorted, because
#: "Alerts before Investigation before System" is how an analyst works, and
#: alphabetical order would put Application first.
GROUP_ORDER: tuple[str, ...] = (
    "Alerts", "Investigation", "System", "Demonstration", "Application",
)


@dataclass
class CommandContext:
    """Everything a handler may need, assembled once at startup.

    Optional members are the subsystems that can legitimately be absent -- no
    LLM, no response layer, no ingestion pipeline. A handler never checks them
    itself; it declares ``requires`` and the registry refuses first.
    """

    console: Any
    settings: Any
    alert_store: Any
    nodes: Any = None
    #: The investigation graph runner. Needed by `investigate`.
    runner: Any = None
    pipeline: Any = None
    approval_gate: Any = None
    investigations: Optional[dict] = None
    soc_agent: Any = None
    registry: Any = None
    #: Operating mode (issue #152). Held on the context rather than as a module
    #: global so a test and the REPL cannot interfere with each other.
    mode_state: Any = None
    demo_registry: Any = None
    #: Set by the quit handler. The loop reads it rather than breaking from
    #: inside a handler, so shutdown happens in one place.
    should_exit: bool = False

    def has(self, name: str) -> bool:
        return getattr(self, name, None) is not None


class CommandError(Exception):
    """A command could not run, with a message meant for the operator.

    Raised by handlers for bad arguments and missing prerequisites. The loop
    prints it in red; it is never a traceback.
    """


@dataclass(frozen=True)
class Command:
    """One REPL command."""

    name: str
    #: One line, shown in `help`.
    summary: str
    handler: Callable[[CommandContext, Sequence[str]], None]
    #: Shown in `help <command>`. Should start with the command name.
    usage: str = ""
    #: Longer explanation for `help <command>`. Optional.
    detail: str = ""
    aliases: tuple[str, ...] = ()
    group: str = "Application"
    #: Context attributes that must be non-None for this command to run.
    requires: tuple[str, ...] = ()
    #: Why that requirement exists, keyed by attribute, for a useful refusal.
    requirement_reasons: dict[str, str] = field(default_factory=dict)

    @property
    def names(self) -> tuple[str, ...]:
        return (self.name, *self.aliases)

    def usage_line(self) -> str:
        return self.usage or self.name

    def missing(self, context: CommandContext) -> list[str]:
        return [name for name in self.requires if not context.has(name)]


class CommandRegistry:
    """Holds the commands, dispatches them, and renders the help."""

    def __init__(self) -> None:
        self._commands: list[Command] = []
        self._by_name: dict[str, Command] = {}

    # -- registration ---------------------------------------------------

    def register(self, command: Command) -> Command:
        """Add `command`. A duplicate name is a programming error, not a warning.

        Two commands answering to one name means the dispatch order decides
        behaviour, which is exactly the ambiguity a registry exists to remove.
        """
        for name in command.names:
            existing = self._by_name.get(name)
            if existing is not None:
                raise ValueError(
                    f"{name!r} is already registered to {existing.name!r}; "
                    "two commands cannot share a name"
                )
        self._commands.append(command)
        for name in command.names:
            self._by_name[name] = command
        return command

    def add(self, **kwargs: Any) -> Command:
        """Convenience wrapper so a caller can register inline."""
        return self.register(Command(**kwargs))

    def extend(self, commands: Iterable[Command]) -> None:
        for command in commands:
            self.register(command)

    # -- lookup ---------------------------------------------------------

    def __len__(self) -> int:
        return len(self._commands)

    def __contains__(self, name: str) -> bool:
        return name.lower() in self._by_name

    @property
    def commands(self) -> tuple[Command, ...]:
        return tuple(self._commands)

    def resolve(self, name: str) -> Optional[Command]:
        return self._by_name.get(name.strip().lower())

    def names(self) -> list[str]:
        """Every name and alias, sorted. Used by completion and help."""
        return sorted(self._by_name)

    def groups(self) -> dict[str, list[Command]]:
        """Commands by group, in display order, each group name-sorted."""
        grouped: dict[str, list[Command]] = {}
        for command in self._commands:
            grouped.setdefault(command.group, []).append(command)
        for members in grouped.values():
            members.sort(key=lambda c: c.name)
        ordered = {g: grouped[g] for g in GROUP_ORDER if g in grouped}
        for group in sorted(grouped):
            ordered.setdefault(group, grouped[group])
        return ordered

    def suggest(self, name: str, limit: int = 3) -> list[str]:
        """Close matches for an unrecognised name.

        Only near misses. A genuine question ("what happened last night") must
        not be answered with "did you mean alerts?", so the cutoff is high and
        anything with whitespace is left alone -- it is a sentence, not a typo.
        """
        candidate = name.strip().lower()
        if not candidate or " " in candidate:
            return []
        return difflib.get_close_matches(candidate, self.names(), n=limit, cutoff=0.7)

    # -- dispatch -------------------------------------------------------

    def dispatch(self, name: str, context: CommandContext, args: Sequence[str]) -> bool:
        """Run the command called `name`. Returns False if we do not own it.

        False means "not a command", which is how the loop knows to hand the
        line to the SOC analyst. Anything the handler raises as
        :class:`CommandError` is the operator's problem and is re-raised for
        the loop to print; anything else is a bug and is logged with a
        traceback rather than crashing the session.
        """
        command = self.resolve(name)
        if command is None:
            return False

        missing = command.missing(context)
        if missing:
            reasons = [
                command.requirement_reasons.get(item, f"{item} is not configured")
                for item in missing
            ]
            raise CommandError(
                f"{command.name} is unavailable: " + "; ".join(reasons)
            )

        command.handler(context, list(args))
        return True

    # -- help -----------------------------------------------------------

    def help_lines(self, name: Optional[str] = None) -> list[str]:
        """Rich-markup help, generated from the registered commands.

        Generated, not written. A hand-maintained help list is the thing that
        drifts, and a help text that lies about what exists is worse than none.
        """
        if name:
            return self._help_for(name)

        # Usage strings are full of square brackets -- `alerts [count|all]` --
        # and rich reads those as markup tags, which silently swallows half of
        # every usage line. Escaped before padding, and padded on the
        # *unescaped* length so the columns still line up visually.
        width = max((len(c.usage_line()) for c in self._commands), default=0) + 2
        lines: list[str] = ["[bold]Available commands:[/bold]"]
        for group, members in self.groups().items():
            lines.append("")
            lines.append(f"  [bold]{group}[/bold]")
            for command in members:
                usage = command.usage_line()
                padding = " " * max(0, width - len(usage))
                lines.append(f"    [cyan]{escape(usage)}[/cyan]{padding} {command.summary}")
        lines.append("")
        lines.append("[dim]help <command> explains one command in full.[/dim]")
        return lines

    def _help_for(self, name: str) -> list[str]:
        command = self.resolve(name)
        if command is None:
            lines = [f"[red]No command called '{name}'.[/red]"]
            suggestions = self.suggest(name)
            if suggestions:
                lines.append(f"[yellow]Did you mean: {', '.join(suggestions)}?[/yellow]")
            lines.append("[dim]Type 'help' for the full list.[/dim]")
            return lines

        lines = [f"[bold cyan]{escape(command.usage_line())}[/bold cyan]", ""]
        lines.append(f"  {command.summary}")
        if command.detail:
            lines.append("")
            for paragraph in command.detail.strip().split("\n"):
                lines.append(f"  {escape(paragraph)}")
        if command.aliases:
            lines.append("")
            lines.append(f"  [dim]Aliases: {', '.join(command.aliases)}[/dim]")
        if command.requires:
            needs = ", ".join(command.requires)
            lines.append("")
            lines.append(f"  [dim]Requires: {needs}[/dim]")
        return lines

    def unknown_lines(self, name: str) -> list[str]:
        """What to print when a name looks like a mistyped command."""
        suggestions = self.suggest(name)
        if not suggestions:
            return []
        return [
            f"[yellow]Unknown command '{name}'. Did you mean: "
            f"{', '.join(suggestions)}?[/yellow]",
            "[dim]Or ask in plain English. Type 'help' for the command list.[/dim]",
        ]
