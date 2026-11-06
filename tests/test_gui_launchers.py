"""The GUI launcher and shared bootstrap (issue #159, QoL#8).

These are text-and-behaviour checks on the shell scripts, in the style of
`tests/soc_agent/test_launcher.py`. The one that matters most is that the
environment setup is not duplicated between the two launchers -- the issue is
explicit about it, and duplication is exactly how they drift until one works
and the other does not.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "Heimdall-CLI.sh"
GUI = ROOT / "Heimdall-GUI.sh"
BOOTSTRAP = ROOT / "scripts" / "bootstrap.sh"

pytestmark = pytest.mark.skipif(
    os.name == "nt", reason="bash launchers are not exercised on Windows"
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ── The files exist and are valid shell ─────────────────────────────────────


@pytest.mark.parametrize("path", [CLI, GUI, BOOTSTRAP])
def test_the_scripts_are_valid_shell(path):
    result = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_the_gui_launcher_is_executable():
    assert GUI.is_file() and os.access(GUI, os.X_OK)


def test_the_bootstrap_exists():
    assert BOOTSTRAP.is_file()


# ── No duplicated environment setup ─────────────────────────────────────────


def test_the_shared_bootstrap_owns_the_environment_setup():
    """venv creation and dependency install live in bootstrap, once."""
    bootstrap = read(BOOTSTRAP)
    assert "-m venv" in bootstrap
    assert "pip install -r requirements.txt" in bootstrap


def test_neither_launcher_duplicates_the_venv_creation():
    """The issue forbids duplicating env setup between the shell scripts."""
    assert "-m venv" not in read(CLI), "the CLI must not create the venv itself"
    assert "-m venv" not in read(GUI), "the GUI must not create the venv itself"


def test_neither_launcher_duplicates_the_dependency_install():
    assert "pip install -r requirements.txt" not in read(CLI)
    assert "pip install -r requirements.txt" not in read(GUI)


def test_both_launchers_source_the_shared_bootstrap():
    for script in (CLI, GUI):
        assert "scripts/bootstrap.sh" in read(script), f"{script.name} does not source bootstrap"


def test_both_launchers_use_the_shared_bringup():
    assert "heimdall_bootstrap" in read(GUI) or "heimdall_setup_python" in read(GUI)
    assert "heimdall_setup_python" in read(CLI)


# ── The CLI can launch the GUI without a second environment ─────────────────


def test_the_cli_offers_a_gui_flag():
    cli = read(CLI)
    assert "--gui" in cli


def test_the_gui_flag_hands_off_to_the_gui_launcher():
    """And reuses the prepared environment rather than setting up another."""
    cli = read(CLI)
    assert re.search(r"exec\s+\"\$ROOT_DIR/Heimdall-GUI\.sh\"", cli)


# ── Process ownership, as strict as the CLI's ───────────────────────────────


def test_the_gui_only_signals_processes_it_owns():
    gui = read(GUI)
    assert "OWNED_PIDS" in gui
    assert "track " in gui
    assert "pkill" not in gui and "killall" not in gui
    assert re.search(r"trap shutdown EXIT INT TERM", gui)


def test_the_gui_refuses_to_double_start_a_backend():
    gui = read(GUI)
    assert "/healthz" in gui
    assert "already answering" in gui or "reusing it" in gui


# ── Help and flags behave ────────────────────────────────────────────────────


def test_gui_help_exits_cleanly_without_starting_anything():
    result = subprocess.run(
        ["bash", str(GUI), "--help"], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0
    assert "dashboard" in result.stdout.lower()


def test_gui_rejects_an_unknown_flag():
    result = subprocess.run(
        ["bash", str(GUI), "--nonsense"], capture_output=True, text=True, timeout=30
    )
    assert result.returncode != 0


def test_gui_check_reports_the_frontend_state():
    """--check validates prerequisites and names the frontend's state."""
    result = subprocess.run(
        ["bash", str(GUI), "--check"], capture_output=True, text=True, timeout=180,
        cwd=str(ROOT),
    )
    out = result.stdout + result.stderr
    assert "Frontend" in out
    assert "Database" in out


# ── The shared bootstrap is sourced, not executed ───────────────────────────


def test_bootstrap_requires_root_dir():
    """Sourced with no ROOT_DIR, it fails loudly rather than guessing."""
    result = subprocess.run(
        ["bash", "-c", f"source {BOOTSTRAP}"], capture_output=True, text=True, timeout=30,
        env={"PATH": os.environ["PATH"]},
    )
    assert result.returncode != 0
    assert "ROOT_DIR" in (result.stdout + result.stderr)
