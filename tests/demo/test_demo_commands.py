"""The `demo` and `mode` commands (issue #152, QoL#1).

Acceptance criteria: `demo --list` displays every registered demonstration,
`demo <name>` executes one, an unknown name returns a useful error showing what
is available, and the terminal always identifies the current mode.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from rich.console import Console

from agent.repl_commands import build_command_registry, cmd_demo, cmd_mode
from src.cli.commands import CommandContext, CommandError
from src.demo import ModeState, OperatingMode, enter_demo_mode


class Settings:
    def __init__(self, dsn: str):
        self.postgres_dsn = dsn
        self.agent_env = "test"
        self.wazuh_api_url = "https://wazuh.test:55000"
        self.ollama_host = "http://localhost:11434"


@pytest.fixture
def context(tmp_path) -> CommandContext:
    return CommandContext(
        console=Console(record=True, width=200),
        settings=Settings(f"sqlite:///{tmp_path / 'alerts.db'}"),
        alert_store=None,
        mode_state=ModeState(),
    )


def printed(context: CommandContext) -> str:
    return context.console.export_text()


# ── demo --list ─────────────────────────────────────────────────────────────


def test_demo_list_shows_every_registered_scenario(context):
    cmd_demo(context, ["--list"])
    text = printed(context)
    from src.demo import build_demo_registry

    for name in build_demo_registry().names():
        assert name in text, f"{name} missing from the listing"


def test_a_bare_demo_lists(context):
    cmd_demo(context, [])
    assert "HEIMDALL DEMO SCENARIOS" in printed(context)


def test_the_listing_shows_the_fields_the_issue_requires(context):
    cmd_demo(context, ["--list"])
    text = printed(context)
    for header in ("name", "category", "expected severity", "data", "runs in", "ready"):
        assert header in text, f"missing column {header!r}"


def test_the_listing_marks_the_data_as_synthetic(context):
    cmd_demo(context, ["--list"])
    text = printed(context)
    assert "synthetic" in text
    assert "isolated database" in text


def test_the_listing_shows_how_to_run_one(context):
    cmd_demo(context, ["--list"])
    assert "demo <demo-name>" in printed(context)


# ── demo <name> ─────────────────────────────────────────────────────────────


def test_an_unknown_demo_errors_with_the_available_names(context):
    """Acceptance criterion: a useful error showing the available names."""
    with pytest.raises(CommandError) as caught:
        cmd_demo(context, ["not-a-real-demo"])
    message = str(caught.value)
    assert "No demonstration called" in message
    assert "Available:" in message
    assert "benign-activity" in message


def test_a_near_miss_is_suggested(context):
    with pytest.raises(CommandError, match="Did you mean"):
        cmd_demo(context, ["ransomwar"])


def test_running_a_demo_announces_demo_mode_prominently(context):
    """The indicator must not be an overlookable footnote."""
    cmd_demo(context, ["degraded-evidence"])
    text = printed(context)
    assert "DEMO MODE" in text
    assert "SYNTHETIC" in text


def test_running_a_demo_states_the_data_provenance(context):
    cmd_demo(context, ["degraded-evidence"])
    text = printed(context)
    assert "synthetic" in text
    assert "not real telemetry" in text


def test_running_a_demo_reports_the_outcome(context):
    cmd_demo(context, ["degraded-evidence"])
    text = printed(context)
    assert "verdict" in text
    assert "insufficient_evidence" in text


def test_running_a_demo_says_nothing_reached_the_operational_store(context):
    cmd_demo(context, ["degraded-evidence"])
    assert "nothing was written to the operational store" in printed(context)


def test_running_a_demo_returns_the_session_to_normal_mode(context):
    cmd_demo(context, ["degraded-evidence"])
    assert context.mode_state.mode is OperatingMode.NORMAL


def test_a_bad_seed_is_refused(context):
    with pytest.raises(CommandError, match="--seed expects a number"):
        cmd_demo(context, ["degraded-evidence", "--seed", "abc"])


def test_the_benign_control_reports_that_nothing_was_contained(context):
    cmd_demo(context, ["benign-activity"])
    text = printed(context)
    assert "nothing" in text.lower()


# ── demo --reset ────────────────────────────────────────────────────────────


def test_reset_clears_demo_data_and_says_which_database(context, tmp_path):
    cmd_demo(context, ["benign-activity"])
    cmd_demo(context, ["--reset"])
    text = printed(context)
    assert "Reset" in text
    assert "demo alert" in text


def test_reset_states_that_operational_data_was_untouched(context):
    cmd_demo(context, ["--reset"])
    assert "was not touched" in printed(context)


def test_reset_cannot_delete_operational_alerts(tmp_path):
    """Acceptance criterion: the reset cannot reset normal operational data."""
    operational = f"sqlite:///{tmp_path / 'alerts.db'}"

    from datetime import datetime, timezone

    from src.models.alert import Alert, Severity
    from src.wazuh.storage import AlertStore

    real = AlertStore(dsn=operational)
    real.save_all([
        Alert(
            id="real-1", ts=datetime(2026, 7, 1, tzinfo=timezone.utc),
            severity=Severity.HIGH, source="wazuh",
        )
    ])
    assert real.count() == 1

    context = CommandContext(
        console=Console(record=True, width=160), settings=Settings(operational),
        alert_store=None, mode_state=ModeState(),
    )
    cmd_demo(context, ["--reset"])

    assert AlertStore(dsn=operational).count() == 1, "the real alert must survive"


def test_reset_is_refused_when_isolation_cannot_be_established(tmp_path):
    context = CommandContext(
        console=Console(record=True), settings=Settings("mysql://u:p@h/heimdall"),
        alert_store=None, mode_state=ModeState(),
    )
    with pytest.raises(CommandError, match="refusing to reset"):
        cmd_demo(context, ["--reset"])


# ── mode ────────────────────────────────────────────────────────────────────


def test_mode_shows_normal_by_default(context):
    cmd_mode(context, [])
    text = printed(context)
    assert "NORMAL MODE" in text
    assert "configured telemetry" in text


def test_mode_shows_demo_when_in_demo_mode(context):
    enter_demo_mode(context.mode_state, demo="ransomware")
    cmd_mode(context, [])
    text = printed(context)
    assert "DEMO MODE" in text
    assert "ransomware" in text


def test_mode_normal_leaves_demo_mode_explicitly(context):
    enter_demo_mode(context.mode_state, demo="x")
    cmd_mode(context, ["normal"])
    assert context.mode_state.mode is OperatingMode.NORMAL
    assert "NORMAL MODE" in printed(context)


def test_mode_normal_when_already_normal_says_so(context):
    cmd_mode(context, ["normal"])
    assert "already in normal mode" in printed(context)


def test_mode_shows_the_transition_history(context):
    enter_demo_mode(context.mode_state, demo="x")
    cmd_mode(context, [])
    assert "Mode history" in printed(context)


def test_mode_rejects_an_unknown_argument(context):
    with pytest.raises(CommandError, match="Usage: mode"):
        cmd_mode(context, ["sideways"])


def test_mode_in_normal_points_at_the_demo_list(context):
    cmd_mode(context, [])
    assert "demo --list" in printed(context)


# ── Registration ────────────────────────────────────────────────────────────


def test_both_commands_are_registered():
    registry = build_command_registry()
    assert "demo" in registry
    assert "mode" in registry


def test_they_are_in_their_own_help_group():
    registry = build_command_registry()
    assert "Demonstration" in registry.groups()
    names = {c.name for c in registry.groups()["Demonstration"]}
    assert names == {"demo", "mode"}


def test_the_help_explains_the_isolation():
    """Asserted on words rather than a phrase: the help is hard-wrapped."""
    registry = build_command_registry()
    text = " ".join(registry.help_lines("demo")).replace("\n", " ")
    assert "isolated" in text
    assert "cannot touch operational data" in text
    assert "reaches the operational store" in text


def test_the_mode_help_says_it_is_never_implicit():
    registry = build_command_registry()
    text = "\n".join(registry.help_lines("mode"))
    assert "never switched implicitly" in text
