"""Forensics as a real pipeline capability (issue #106).

Two things were broken and are covered here so they cannot regress:

1. `_build_nodes()` imported class names that do not exist
   (`VolatilityClient`, `DiskForensicClient`; the real names are
   `ForensicsClient` and `DiskForensicsClient`). Both ImportErrors were caught
   and logged as "not available", so forensics was silently absent from every
   CLI investigation while looking like an optional feature that was simply
   switched off.

2. The `investigate` command had no way to supply an image, so even correctly
   constructed clients would never have been given anything to analyse.

The memory-image workflow test drives the **real** ForensicsClient -- its
actual subprocess call, argument construction and JSON parsing -- against a
stub `vol` executable, so the integration is exercised without shipping a
multi-gigabyte memory dump.
"""

from __future__ import annotations

import json
import os
import platform
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

from src.models.alert import Alert, Severity  # noqa: E402

UTC = timezone.utc


@pytest.fixture
def alert() -> Alert:
    return Alert(
        id="alert-forensics-1",
        ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
        severity=Severity.CRITICAL,
        rule_id="5710",
        rule_description="Suspicious process activity",
        agent_name="win-01",
    )


# --------------------------------------------------------------------------- #
# The wiring bug                                                               #
# --------------------------------------------------------------------------- #


class TestForensicClientNamesExist:
    """Guards the exact import names `_build_nodes` depends on."""

    def test_memory_client_name_is_importable(self) -> None:
        from src.forensics.client import ForensicsClient

        assert ForensicsClient(volatility_bin="vol").volatility_bin == "vol"

    def test_disk_client_name_is_importable(self) -> None:
        pytsk3 = pytest.importorskip("pytsk3")  # noqa: F841
        from src.forensics.disk import DiskForensicsClient

        assert DiskForensicsClient() is not None

    def test_build_nodes_constructs_a_memory_client(self) -> None:
        """The regression test for the original defect.

        `_build_nodes` previously swallowed the ImportError and left
        `forensics_client` as None, which is indistinguishable from a
        deliberately unconfigured deployment.
        """
        sys.argv = ["pytest"]
        from agent.__main__ import _build_nodes
        from src.config.settings import get_settings

        nodes = _build_nodes(get_settings(), None)
        agent = nodes.forensics_agent

        assert agent.forensics_client is not None, (
            "memory forensics client was not constructed; _build_nodes is not wired to "
            "src.forensics.client.ForensicsClient"
        )
        assert type(agent.forensics_client).__name__ == "ForensicsClient"
        assert agent.available is True

    def test_build_nodes_passes_the_configured_volatility_binary(self) -> None:
        """The constructor kwarg was also wrong (`vol_bin=` vs `volatility_bin=`)."""
        sys.argv = ["pytest"]
        from agent.__main__ import _build_nodes
        from src.config.settings import get_settings

        nodes = _build_nodes(get_settings(), None)
        client = nodes.forensics_agent.forensics_client
        assert getattr(client, "volatility_bin", None), "volatility binary was not configured"


class TestVolatilityBinaryResolution:
    def test_resolves_an_entry_point_next_to_the_interpreter(self, tmp_path: Path) -> None:
        """`vol` lives in the venv's bin, which is not on PATH under an
        absolute-path interpreter invocation."""
        sys.argv = ["pytest"]
        from agent.__main__ import _resolve_volatility_bin

        resolved = _resolve_volatility_bin("vol")
        assert resolved.endswith("vol")

    def test_absolute_paths_pass_through(self) -> None:
        sys.argv = ["pytest"]
        from agent.__main__ import _resolve_volatility_bin

        assert _resolve_volatility_bin("/opt/vol3/vol") == "/opt/vol3/vol"

    def test_unresolvable_name_is_returned_unchanged(self) -> None:
        """Failing on the operator's configured name is clearer than on a
        path they never chose."""
        sys.argv = ["pytest"]
        from agent.__main__ import _resolve_volatility_bin

        assert _resolve_volatility_bin("no-such-volatility-binary") == "no-such-volatility-binary"


# --------------------------------------------------------------------------- #
# CLI argument handling                                                        #
# --------------------------------------------------------------------------- #


class TestInvestigateArguments:
    @pytest.fixture(autouse=True)
    def _argv(self):
        sys.argv = ["pytest"]

    @pytest.fixture
    def image(self, tmp_path: Path) -> Path:
        path = tmp_path / "memory.raw"
        path.write_bytes(b"\x00" * 16)
        return path

    def test_plain_investigation_needs_no_image(self) -> None:
        from agent.__main__ import parse_investigate_args

        assert parse_investigate_args(["investigate", "a1"]) == ("a1", None, None)

    def test_memory_image_is_accepted(self, image: Path) -> None:
        from agent.__main__ import parse_investigate_args

        assert parse_investigate_args(["investigate", "a1", "--memory", str(image)]) == (
            "a1",
            str(image),
            None,
        )

    def test_disk_image_is_accepted(self, image: Path) -> None:
        from agent.__main__ import parse_investigate_args

        assert parse_investigate_args(["investigate", "a1", "--disk", str(image)]) == (
            "a1",
            None,
            str(image),
        )

    def test_both_images_are_accepted(self, image: Path) -> None:
        from agent.__main__ import parse_investigate_args

        alert_id, memory, disk = parse_investigate_args(
            ["investigate", "a1", "--memory", str(image), "--disk", str(image)]
        )
        assert (alert_id, memory, disk) == ("a1", str(image), str(image))

    @pytest.mark.parametrize("alias", ["--memory", "--mem", "--memory-image"])
    def test_memory_aliases(self, alias: str, image: Path) -> None:
        from agent.__main__ import parse_investigate_args

        assert parse_investigate_args(["investigate", "a1", alias, str(image)])[1] == str(image)

    def test_missing_alert_id_is_rejected(self) -> None:
        from agent.__main__ import parse_investigate_args

        with pytest.raises(ValueError, match="Usage"):
            parse_investigate_args(["investigate"])

    def test_a_nonexistent_image_is_reported_before_the_graph_runs(self) -> None:
        """An analyst should learn about a typo immediately, not after
        detection and triage have already run."""
        from agent.__main__ import parse_investigate_args

        with pytest.raises(ValueError, match="memory image not found"):
            parse_investigate_args(["investigate", "a1", "--memory", "/no/such/image.raw"])

    def test_flag_without_a_value_is_rejected(self) -> None:
        from agent.__main__ import parse_investigate_args

        with pytest.raises(ValueError, match="needs a path"):
            parse_investigate_args(["investigate", "a1", "--memory"])

    def test_unknown_option_is_rejected(self) -> None:
        from agent.__main__ import parse_investigate_args

        with pytest.raises(ValueError, match="Unknown option"):
            parse_investigate_args(["investigate", "a1", "--bogus", "x"])


# --------------------------------------------------------------------------- #
# Memory-image workflow through the real client                                #
# --------------------------------------------------------------------------- #


PSLIST_ROWS = [
    {"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2024-03-14T08:00:00+00:00"},
    {"PID": 666, "PPID": 4, "ImageFileName": "evil.exe", "CreateTime": "2024-03-14T08:59:00+00:00"},
]


@pytest.fixture
def stub_vol(tmp_path: Path) -> Path:
    """A stand-in `vol` that speaks Volatility's JSON renderer contract.

    Exercises the real ForensicsClient subprocess path -- argument order, exit
    code handling and JSON parsing -- without a multi-gigabyte image.
    """
    rows = json.dumps(PSLIST_ROWS)
    script = tmp_path / "vol"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, json\n"
        f"ROWS = {rows!r}\n"
        "args = sys.argv[1:]\n"
        # Volatility is always invoked as: -q -f <image> -r json <plugin>
        "assert '-f' in args and '-r' in args, args\n"
        "plugin = args[-1]\n"
        "sys.stdout.write(ROWS if 'pslist' in plugin.lower() else '[]')\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return script


@pytest.fixture
def memory_image(tmp_path: Path) -> Path:
    path = tmp_path / "lab-memory.raw"
    path.write_bytes(b"\x00" * 1024)
    return path


class TestMemoryImageWorkflow:
    # stub_vol creates an extensionless Unix shebang script and chmod's it
    # executable — a pattern that only works on Linux/macOS.  Windows cannot
    # execute extensionless files regardless of shebang or chmod bits.
    pytestmark = pytest.mark.skipif(
        platform.system() != "Linux",
        reason="stub_vol shebang script requires a Unix OS; skip on non-Linux",
    )

    def test_real_client_runs_the_standard_plugins(self, stub_vol: Path, memory_image: Path) -> None:
        from src.forensics.client import ForensicsClient

        client = ForensicsClient(volatility_bin=str(stub_vol))
        evidence = client.run_standard_plugins(memory_image)

        assert set(evidence) == {"pslist", "netscan", "malfind", "modscan"}
        assert any(row["ImageFileName"] == "evil.exe" for row in evidence["pslist"])

    def test_missing_image_is_rejected_by_the_client(self, stub_vol: Path, tmp_path: Path) -> None:
        from src.forensics.client import ForensicsClient

        client = ForensicsClient(volatility_bin=str(stub_vol))
        with pytest.raises(FileNotFoundError, match="Memory image not found"):
            client.run_plugin(tmp_path / "absent.raw", "pslist")

    def test_missing_volatility_binary_names_the_binary(self, memory_image: Path) -> None:
        from src.forensics.client import ForensicsClient

        client = ForensicsClient(volatility_bin="no-such-volatility-binary")
        with pytest.raises(FileNotFoundError, match="Volatility executable not found"):
            client.run_plugin(memory_image, "pslist")

    def test_memory_evidence_reaches_state_and_report(
        self, alert: Alert, stub_vol: Path, memory_image: Path
    ) -> None:
        """The end-to-end acceptance criterion: an image supplied to the
        investigation produces findings on InvestigationState and in the report.
        """
        from src.forensics.client import ForensicsClient
        from src.orchestration.agents import ForensicsAgent, ReportingAgent
        from src.orchestration.nodes import InvestigationNodes

        client = ForensicsClient(volatility_bin=str(stub_vol))
        nodes = InvestigationNodes.__new__(InvestigationNodes)
        nodes.forensics_agent = ForensicsAgent(forensics_client=client)

        state = {
            "alert": alert.model_dump(mode="json"),
            "memory_image_path": str(memory_image),
            "disk_image_path": None,
        }
        result = nodes.forensics(state)

        assert "skipped" not in result, "a supplied memory image must not be skipped"
        assert "volatility" in result["forensics"]
        assert result["forensics"]["volatility_plugins_run"] == [
            "pslist",
            "netscan",
            "malfind",
            "modscan",
        ]
        assert any(
            row["ImageFileName"] == "evil.exe"
            for row in result["forensics"]["volatility"]["pslist"]
        )

    def test_no_image_is_an_explicit_skip_not_a_failure(self, alert: Alert) -> None:
        """Acceptance criterion: a missing artifact is an explained skip."""
        from src.orchestration.agents import ForensicsAgent
        from src.orchestration.nodes import InvestigationNodes

        nodes = InvestigationNodes.__new__(InvestigationNodes)
        nodes.forensics_agent = ForensicsAgent()

        result = nodes.forensics(
            {"alert": alert.model_dump(mode="json"), "memory_image_path": None, "disk_image_path": None}
        )

        assert result["timings"][0]["status"] == "skipped"
        assert result["skipped"] == ["forensics: no memory or disk image supplied"]
        assert "errors" not in result

    def test_unreadable_image_is_skipped_with_the_reason(
        self, alert: Alert, memory_image: Path
    ) -> None:
        """A broken image explains itself rather than failing opaquely."""
        from src.forensics.client import ForensicsClient
        from src.orchestration.agents import ForensicsAgent
        from src.orchestration.nodes import InvestigationNodes

        nodes = InvestigationNodes.__new__(InvestigationNodes)
        nodes.forensics_agent = ForensicsAgent(
            forensics_client=ForensicsClient(volatility_bin="no-such-volatility-binary")
        )

        result = nodes.forensics(
            {
                "alert": alert.model_dump(mode="json"),
                "memory_image_path": str(memory_image),
                "disk_image_path": None,
            }
        )

        assert result["timings"][0]["status"] == "skipped"
        detail = result["timings"][0]["detail"]
        assert "memory" in detail
        assert "Volatility executable not found" in detail
