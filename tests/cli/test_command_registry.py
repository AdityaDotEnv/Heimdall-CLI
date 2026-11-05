"""The command registry (issue #154, QoL#3).

The registry exists to stop three things: help text that drifts from what is
dispatched, adding a command meaning a parser edit, and a typo being answered by
a language model. Each gets a test.
"""

from __future__ import annotations

import pytest

from src.cli.commands import (
    GROUP_ORDER,
    Command,
    CommandContext,
    CommandError,
    CommandRegistry,
)


def noop(ctx, args) -> None:
    return None


@pytest.fixture
def registry() -> CommandRegistry:
    r = CommandRegistry()
    r.add(name="alerts", summary="List alerts", usage="alerts [count]", group="Alerts", handler=noop)
    r.add(name="investigate", summary="Investigate", usage="investigate <id>",
          group="Investigation", handler=noop)
    r.add(name="quit", summary="Exit", aliases=("exit",), group="Application", handler=noop)
    return r


@pytest.fixture
def context() -> CommandContext:
    return CommandContext(console=None, settings=object(), alert_store=object())


# ── Registration ────────────────────────────────────────────────────────────


def test_commands_resolve_by_name(registry):
    assert registry.resolve("alerts").name == "alerts"
    assert registry.resolve("ALERTS").name == "alerts", "lookup is case-insensitive"
    assert registry.resolve("  alerts  ").name == "alerts"


def test_aliases_resolve_to_the_same_command(registry):
    assert registry.resolve("exit") is registry.resolve("quit")


def test_an_unknown_name_resolves_to_none(registry):
    assert registry.resolve("nonsense") is None


def test_a_duplicate_name_is_refused(registry):
    """Two commands on one name means dispatch order decides behaviour."""
    with pytest.raises(ValueError, match="already registered"):
        registry.add(name="alerts", summary="dup", handler=noop)


def test_a_name_colliding_with_an_alias_is_refused(registry):
    with pytest.raises(ValueError, match="already registered"):
        registry.add(name="exit", summary="dup", handler=noop)


def test_registering_does_not_require_touching_a_parser(registry):
    """The point of the registry: a new command is one call."""
    before = len(registry)
    registry.add(name="brandnew", summary="new", group="System", handler=noop)
    assert len(registry) == before + 1
    assert "brandnew" in registry


# ── Dispatch ────────────────────────────────────────────────────────────────


def test_dispatch_runs_the_handler(registry, context):
    seen = {}
    registry.add(
        name="probe", summary="probe", handler=lambda ctx, args: seen.update(args=list(args))
    )
    assert registry.dispatch("probe", context, ["a", "b"]) is True
    assert seen["args"] == ["a", "b"]


def test_dispatch_returns_false_for_an_unowned_name(registry, context):
    """False is how the loop knows to hand the line to the SOC analyst."""
    assert registry.dispatch("what happened last night", context, []) is False


def test_a_missing_requirement_refuses_with_a_reason(registry, context):
    registry.add(
        name="pending", summary="pending", handler=noop,
        requires=("approval_gate",),
        requirement_reasons={"approval_gate": "the response layer is not configured"},
    )
    with pytest.raises(CommandError, match="the response layer is not configured"):
        registry.dispatch("pending", context, [])


def test_a_satisfied_requirement_runs(registry):
    ran = []
    registry.add(
        name="pending", summary="pending", handler=lambda c, a: ran.append(True),
        requires=("approval_gate",),
    )
    context = CommandContext(
        console=None, settings=object(), alert_store=object(), approval_gate=object()
    )
    assert registry.dispatch("pending", context, []) is True
    assert ran == [True]


def test_a_requirement_without_a_stated_reason_still_refuses_clearly(registry, context):
    registry.add(name="needy", summary="needy", handler=noop, requires=("nodes",))
    with pytest.raises(CommandError, match="nodes is not configured"):
        registry.dispatch("needy", context, [])


def test_quit_sets_the_exit_flag_rather_than_exiting(context):
    """Teardown belongs in the loop, in one place."""
    from agent.repl_commands import cmd_quit

    assert context.should_exit is False
    cmd_quit(context, [])
    assert context.should_exit is True


# ── Did-you-mean, and not answering sentences ───────────────────────────────


@pytest.mark.parametrize("typo,expected", [
    ("alert", "alerts"),
    ("alerts ", "alerts"),
    ("investigte", "investigate"),
    ("qui", "quit"),
])
def test_a_near_miss_is_suggested(registry, typo, expected):
    assert expected in registry.suggest(typo)


@pytest.mark.parametrize("question", [
    "what happened with the latest alert",
    "why was this flagged",
    "show me the health of heimdall",
])
def test_a_plain_english_question_is_not_treated_as_a_typo(registry, question):
    """A sentence must reach the analyst, not get a did-you-mean."""
    assert registry.suggest(question) == []


def test_an_unrelated_word_gets_no_suggestion(registry):
    assert registry.suggest("xyzzy") == []


def test_unknown_lines_are_empty_when_there_is_no_near_miss(registry):
    """Empty means "hand it to the model", which is the desired behaviour."""
    assert registry.unknown_lines("tell me about tuesday") == []


def test_unknown_lines_name_the_candidates(registry):
    lines = registry.unknown_lines("alert")
    assert lines and any("alerts" in line for line in lines)


# ── Help is generated, not written ──────────────────────────────────────────


def test_help_lists_every_registered_command(registry):
    text = "\n".join(registry.help_lines())
    for command in registry.commands:
        assert command.name in text, f"{command.name} missing from help"


def test_help_cannot_list_a_command_that_does_not_exist(registry):
    """The drift this prevents: a help entry with no handler behind it."""
    text = "\n".join(registry.help_lines())
    for word in ("decommissioned", "removedcommand"):
        assert word not in text


def test_help_groups_are_in_the_declared_order(registry):
    groups = list(registry.groups())
    declared = [g for g in GROUP_ORDER if g in groups]
    assert groups[: len(declared)] == declared


def test_help_for_one_command_includes_its_detail(registry):
    registry.add(
        name="detailed", summary="short", usage="detailed <x>",
        detail="A longer paragraph.", handler=noop,
    )
    text = "\n".join(registry.help_lines("detailed"))
    assert "detailed <x>" in text
    assert "A longer paragraph." in text


def test_help_for_an_unknown_command_suggests_and_does_not_raise(registry):
    text = "\n".join(registry.help_lines("alert"))
    assert "No command called" in text
    assert "alerts" in text


def test_help_mentions_aliases(registry):
    assert "exit" in "\n".join(registry.help_lines("quit"))


def test_usage_brackets_survive_rich_markup(registry):
    """`[count]` is valid rich markup, so unescaped usage lines get eaten."""
    from rich.console import Console

    console = Console(record=True, width=200)
    for line in registry.help_lines():
        console.print(line)
    text = console.export_text()
    assert "alerts [count]" in text
    assert "investigate <id>" in text


def test_usage_brackets_survive_in_single_command_help(registry):
    from rich.console import Console

    console = Console(record=True, width=200)
    for line in registry.help_lines("alerts"):
        console.print(line)
    assert "alerts [count]" in console.export_text()
