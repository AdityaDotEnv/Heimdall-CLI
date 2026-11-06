"""The Heimdall-CLI launcher (issue #104).

The launcher is the application's front door, so the properties worth pinning
are the ones a user would notice: it validates without side effects, it only
ever tears down processes it started, and it degrades rather than refusing to
start when something optional is missing.
"""

from __future__ import annotations

import os
import platform
import re
import subprocess
from pathlib import Path

import pytest

# Heimdall-CLI.sh is a bash script; tests call bash directly.  On Windows,
# bash is not a native executable and the WSL relay may not be available.
# This suite is exclusively meaningful on Linux.
pytestmark = pytest.mark.skipif(
    platform.system() != "Linux",
    reason="Launcher tests require bash; skip on non-Linux",
)

ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / "Heimdall-CLI.sh"
BOOTSTRAP = ROOT / "scripts" / "bootstrap.sh"


@pytest.fixture(scope="module")
def script() -> str:
    """The launcher's effective text: the CLI plus the bootstrap it sources.

    Since #159 the shared environment setup (venv, dependencies, configuration)
    lives in scripts/bootstrap.sh, which Heimdall-CLI.sh sources, so the
    launcher's behaviour is the union of the two files. These content checks
    read that union rather than the CLI file alone -- the setup logic is still
    present and still runs, it has just stopped being duplicated.
    """
    return LAUNCHER.read_text(encoding="utf-8") + "\n" + BOOTSTRAP.read_text(encoding="utf-8")


class TestLauncherExists:
    def test_there_is_a_single_executable_entry_point(self) -> None:
        assert LAUNCHER.is_file(), "Heimdall-CLI.sh is the documented entry point"
        assert os.access(LAUNCHER, os.X_OK), "launcher must be executable"

    def test_it_is_valid_shell(self) -> None:
        result = subprocess.run(["bash", "-n", str(LAUNCHER)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_help_exits_cleanly_without_starting_anything(self) -> None:
        result = subprocess.run(
            ["bash", str(LAUNCHER), "--help"], capture_output=True, text=True, timeout=60
        )
        assert result.returncode == 0
        assert "Heimdall-CLI" in result.stdout

    def test_an_unknown_flag_is_rejected(self) -> None:
        result = subprocess.run(
            ["bash", str(LAUNCHER), "--definitely-not-a-flag"],
            capture_output=True, text=True, timeout=60,
        )
        assert result.returncode != 0
        assert "Unknown option" in result.stderr


class TestStartupExperience:
    def test_ascii_art_is_displayed(self, script: str) -> None:
        assert "banner()" in script
        assert "█" in script, "HEIMDALL-CLI ASCII art is an explicit requirement"

    def test_it_announces_itself_as_a_soc_analyst(self, script: str) -> None:
        assert "Cybersecurity SOC Analyst" in script

    def test_health_checks_are_displayed(self, script: str) -> None:
        for label in (
            "Python environment",
            "Python dependencies",
            "Configuration",
            "LSTM model weights",
            "CNN model weights",
            "LLM runtime",
            "SOC analyst model",
            "Wazuh",
        ):
            assert label in script, f"startup does not report {label!r}"

    def test_a_ready_marker_precedes_the_prompt(self, script: str) -> None:
        assert "HEIMDALL-CLI READY" in script

    def test_the_repl_is_launched_automatically(self, script: str) -> None:
        assert re.search(r'"\$PY"\s+-m\s+agent', script), "launcher must start the agent REPL"


class TestBootstrap:
    def test_the_virtualenv_is_created_when_absent(self, script: str) -> None:
        assert "-m venv" in script

    def test_dependencies_are_installed_from_requirements(self, script: str) -> None:
        assert "pip install -r requirements.txt" in script

    def test_the_model_is_pulled_when_missing(self, script: str) -> None:
        assert "ollama pull" in script

    def test_an_unfetched_lfs_pointer_is_diagnosed(self, script: str) -> None:
        """A pointer stub is not a model; saying 'missing' would mislead."""
        assert "git-lfs" in script
        assert "git lfs pull" in script

    def test_offline_mode_refuses_to_fetch(self, script: str) -> None:
        assert "--offline" in script
        assert "OFFLINE" in script


class TestProcessOwnership:
    def test_only_tracked_processes_are_signalled(self, script: str) -> None:
        """It must never kill an Ollama the user was already running."""
        assert "OWNED_PIDS" in script
        assert "track " in script
        for signal_line in re.findall(r"kill -(?:TERM|KILL)[^\n]*", script):
            assert "$pid" in signal_line, f"untargeted kill: {signal_line}"

    def test_shutdown_runs_on_exit_and_on_signals(self, script: str) -> None:
        assert re.search(r"trap shutdown EXIT INT TERM", script)

    def test_termination_is_graceful_before_forceful(self, script: str) -> None:
        term = script.index("kill -TERM")
        hard = script.index("kill -KILL")
        assert term < hard, "SIGKILL must only follow an unheeded SIGTERM"

    def test_pkill_and_killall_are_never_used(self, script: str) -> None:
        """Both match by name and would hit processes Heimdall does not own."""
        assert "pkill" not in script
        assert "killall" not in script


class TestDegradation:
    def test_missing_wazuh_warns_rather_than_aborting(self, script: str) -> None:
        assert "Heimdall will run without live Wazuh ingestion" in script

    def test_missing_model_weights_warn_rather_than_aborting(self, script: str) -> None:
        assert "detection will be degraded without model weights" in script
