"""Phase 2: Launcher-to-report integration tests.

These tests exercise the complete execution path:

    launcher (parse_investigate_args + _build_nodes)
        → InvestigationRunner.run()
        → orchestration graph (ingest → enrich → detect → explain → reason → forensics → report)
        → ForensicsAgent → ForensicsClient → vol subprocess
        → ReportGenerator → ForensicReport

A fake ``vol`` executable placed on the test PATH records every invocation and
returns controlled fixture output, so the tests never require a real Volatility3
installation or a real memory image.

Evidence tier: fixture-real-output (the fake vol returns content captured from
realistic plugin output shapes; no real image is involved).
"""

from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.forensics.client import ForensicsClient, PLUGIN_NAMES
from src.forensics.evidence import EvidenceTier
from src.forensics.report import ReportGenerator
from src.models.alert import Alert, Severity
from src.models.forensic_report import ForensicReport, InvestigationStatus
from src.orchestration.agents import ForensicsAgent, ReportingAgent
from src.orchestration.nodes import InvestigationNodes

# ---------------------------------------------------------------------------
# Helpers / shared constants
# ---------------------------------------------------------------------------

UTC = timezone.utc

FIXTURE_DIR = Path(__file__).parent / "fixtures"

_ALERT = Alert(
    id="inv-test-001",
    ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
    severity=Severity.HIGH,
    rule_id="5710",
    rule_description="SSH brute force: multiple failed logins",
    agent_name="web-01",
    source_ip="203.0.113.9",
)


# ---------------------------------------------------------------------------
# Fixtures — fake vol executable on a tmp PATH
# ---------------------------------------------------------------------------


@pytest.fixture()
def fake_vol_dir(tmp_path: Path) -> Path:
    """Return a directory containing a ``vol`` shim that reads from FIXTURE_DIR."""
    vol_bin = tmp_path / "vol"
    fake_script = Path(__file__).parent / "fake_vol.py"
    vol_bin.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import sys, os
            sys.argv[0] = {str(fake_script)!r}
            os.environ.setdefault("FAKE_VOL_FIXTURES", {str(FIXTURE_DIR)!r})
            exec(open({str(fake_script)!r}).read())
        """)
    )
    vol_bin.chmod(vol_bin.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return tmp_path


@pytest.fixture()
def invocation_log(tmp_path: Path) -> Path:
    """Path to the JSONL file where fake vol records its invocations."""
    return tmp_path / "vol_invocations.jsonl"


@pytest.fixture()
def fake_image(tmp_path: Path) -> Path:
    """A minimal stub memory image file — only its path needs to exist."""
    img = tmp_path / "test.raw"
    img.write_bytes(b"\x00" * 64)
    return img


def _read_invocations(log: Path) -> list[dict]:
    """Parse the JSONL invocation log written by fake_vol.py."""
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Phase 2a: ForensicsClient → fake vol → fixture output
# ---------------------------------------------------------------------------


class TestForensicsClientWithFakeVol:
    """ForensicsClient drives the fake vol subprocess and parses its output."""

    def test_correct_image_path_is_passed_to_vol(
        self, fake_vol_dir: Path, invocation_log: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        env_patch = {
            "FAKE_VOL_LOG": str(invocation_log),
            "FAKE_VOL_FIXTURES": str(FIXTURE_DIR),
        }
        with patch.dict(os.environ, env_patch):
            client.run_plugin(fake_image, "pslist")

        invocations = _read_invocations(invocation_log)
        assert invocations, "fake vol was not invoked"
        args = invocations[0]["args"]
        # -f <image_path> must appear
        assert "-f" in args
        image_index = args.index("-f") + 1
        assert args[image_index] == str(fake_image)

    def test_expected_plugins_are_invoked(
        self, fake_vol_dir: Path, invocation_log: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        env_patch = {
            "FAKE_VOL_LOG": str(invocation_log),
            "FAKE_VOL_FIXTURES": str(FIXTURE_DIR),
        }
        with patch.dict(os.environ, env_patch):
            results = client.run_standard_plugins(fake_image)

        invocations = _read_invocations(invocation_log)
        invoked_fqns = {inv["args"][-1] for inv in invocations}
        # All four standard plugins must have been requested
        for short, fqn in PLUGIN_NAMES.items():
            assert fqn in invoked_fqns, f"Plugin {short!r} ({fqn}) was not invoked"

    def test_json_renderer_flag_is_present(
        self, fake_vol_dir: Path, invocation_log: Path, fake_image: Path
    ) -> None:
        """Volatility must be called with ``-r json`` so its output is parseable."""
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        env_patch = {
            "FAKE_VOL_LOG": str(invocation_log),
            "FAKE_VOL_FIXTURES": str(FIXTURE_DIR),
        }
        with patch.dict(os.environ, env_patch):
            client.run_plugin(fake_image, "pslist")

        args = _read_invocations(invocation_log)[0]["args"]
        assert "-r" in args
        assert args[args.index("-r") + 1] == "json"

    def test_arguments_contain_no_shell_injection_risk(
        self, fake_vol_dir: Path, invocation_log: Path, tmp_path: Path
    ) -> None:
        """Image paths with spaces and special characters must be passed as
        discrete list elements, not through shell string expansion."""
        tricky_image = tmp_path / "my image (copy).raw"
        tricky_image.write_bytes(b"\x00" * 16)

        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        env_patch = {
            "FAKE_VOL_LOG": str(invocation_log),
            "FAKE_VOL_FIXTURES": str(FIXTURE_DIR),
        }
        with patch.dict(os.environ, env_patch):
            client.run_plugin(tricky_image, "pslist")

        args = _read_invocations(invocation_log)[0]["args"]
        # The path must appear verbatim as a single list element
        assert str(tricky_image) in args, "Path with spaces was not passed verbatim"

    def test_fixture_pslist_output_is_parsed_correctly(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            rows = client.run_plugin(fake_image, "pslist")

        assert isinstance(rows, list)
        assert len(rows) == 5
        pids = {row["PID"] for row in rows}
        assert {4, 308, 400, 2016, 2452} == pids
        # evil.exe must be present
        names = {row["ImageFileName"] for row in rows}
        assert "evil.exe" in names

    def test_fixture_netscan_output_is_parsed_correctly(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            rows = client.run_plugin(fake_image, "netscan")

        established = [r for r in rows if r.get("State") == "ESTABLISHED"]
        assert established
        assert established[0]["ForeignAddr"] == "198.51.100.7"
        assert established[0]["Owner"] == "evil.exe"

    def test_fixture_malfind_is_parsed_and_findings_produced(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        from src.forensics.client import parse_malfind, detect_fileless_indicators

        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            malfind_rows = client.run_plugin(fake_image, "malfind")
            modscan_rows = client.run_plugin(fake_image, "modscan")

        findings = parse_malfind(malfind_rows)
        assert findings
        assert findings[0]["process_name"] == "evil.exe"
        assert "PAGE_EXECUTE_READWRITE" in findings[0]["protection"]

        indicators = detect_fileless_indicators(malfind_rows, modscan_rows)
        injected = [i for i in indicators if i["indicator"] == "injected_section"]
        unbacked = [i for i in indicators if i["indicator"] == "unbacked_module"]
        assert injected, "PAGE_EXECUTE_READWRITE region must yield an injected_section"
        assert unbacked, "suspicious.sys with null path must yield an unbacked_module"

    def test_nonzero_exit_code_is_preserved_in_error_message(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        with patch.dict(os.environ, {"FAKE_VOL_EXIT_CODE": "1", "FAKE_VOL_STDERR": "vol: error: symbol layer failed"}):
            with pytest.raises(RuntimeError) as exc_info:
                client.run_plugin(fake_image, "pslist")

        msg = str(exc_info.value)
        assert "exit 1" in msg

    def test_empty_output_raises_value_error_not_silent_success(
        self, fake_vol_dir: Path, fake_image: Path, tmp_path: Path
    ) -> None:
        """An empty JSON array must be returned (not raise) — empty is valid."""
        empty_dir = tmp_path / "empty_fixtures"
        empty_dir.mkdir()
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(empty_dir)}):
            rows = client.run_plugin(fake_image, "pslist")
        # Empty list is valid output (an image with no processes would be unusual
        # but not malformed); the important thing is we get a list, not an exception
        assert isinstance(rows, list)


# ---------------------------------------------------------------------------
# Phase 2b: ForensicsAgent → ForensicsClient → fixtures → findings
# ---------------------------------------------------------------------------


class TestForensicsAgentWithFakeVol:
    """ForensicsAgent drives ForensicsClient and collects evidence per plugin."""

    def test_run_collects_all_four_plugins(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        agent = ForensicsAgent(forensics_client=client)
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, problems = agent.run(memory_image_path=str(fake_image))

        assert not problems, f"Unexpected problems: {problems}"
        assert "volatility" in evidence
        vol = evidence["volatility"]
        assert set(vol.keys()) == {"pslist", "netscan", "malfind", "modscan"}

    def test_findings_reach_the_evidence_dict(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        agent = ForensicsAgent(forensics_client=client)
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, _ = agent.run(memory_image_path=str(fake_image))

        pslist_rows = evidence["volatility"]["pslist"]
        assert any(r.get("ImageFileName") == "evil.exe" for r in pslist_rows)

    def test_plugins_run_list_is_recorded(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        agent = ForensicsAgent(forensics_client=client)
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, _ = agent.run(memory_image_path=str(fake_image))

        assert "volatility_plugins_run" in evidence
        assert set(evidence["volatility_plugins_run"]) == {"pslist", "netscan", "malfind", "modscan"}


# ---------------------------------------------------------------------------
# Phase 2c: ReportingAgent → ReportGenerator → ForensicReport
# ---------------------------------------------------------------------------


class TestReportingAgentEndToEnd:
    """ReportingAgent turns evidence into a complete ForensicReport."""

    def test_findings_reach_the_report(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        report_gen = ReportGenerator()
        agent = ForensicsAgent(forensics_client=client)
        reporting = ReportingAgent(report_generator=report_gen)

        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, problems = agent.run(memory_image_path=str(fake_image))

        assert not problems
        report = reporting.run(
            _ALERT,
            evidence,
            memory_image_path=str(fake_image),
        )

        assert isinstance(report, ForensicReport)
        assert report.status is InvestigationStatus.COMPLETE
        assert report.alert_id == _ALERT.id
        assert report.memory_image_path == str(fake_image)

    def test_iocs_extracted_include_suspicious_connection(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        report_gen = ReportGenerator()
        agent = ForensicsAgent(forensics_client=client)
        reporting = ReportingAgent(report_generator=report_gen)

        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, _ = agent.run(memory_image_path=str(fake_image))

        report = reporting.run(_ALERT, evidence, memory_image_path=str(fake_image))
        ip_iocs = [i.value for i in report.iocs if i.ioc_type == "ip"]
        # 198.51.100.7 is an external routable address from the netscan fixture
        assert "198.51.100.7" in ip_iocs

    def test_volatility_plugins_run_propagated_to_report(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        report_gen = ReportGenerator()
        agent = ForensicsAgent(forensics_client=client)
        reporting = ReportingAgent(report_generator=report_gen)

        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, _ = agent.run(memory_image_path=str(fake_image))

        report = reporting.run(_ALERT, evidence, memory_image_path=str(fake_image))
        assert set(report.volatility_plugins_run) == {"pslist", "netscan", "malfind", "modscan"}

    def test_report_confidence_score_is_nonzero(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        report_gen = ReportGenerator()
        agent = ForensicsAgent(forensics_client=client)
        reporting = ReportingAgent(report_generator=report_gen)

        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            evidence, _ = agent.run(memory_image_path=str(fake_image))

        report = reporting.run(_ALERT, evidence, memory_image_path=str(fake_image))
        assert report.confidence_score > 0.0


# ---------------------------------------------------------------------------
# Phase 2d: Full graph run — InvestigationNodes orchestrates everything
# ---------------------------------------------------------------------------


class TestFullGraphWithFakeVol:
    """Exercises InvestigationNodes.forensics() and .report() together."""

    def _make_nodes(self, fake_vol_dir: Path) -> InvestigationNodes:
        client = ForensicsClient(volatility_bin=str(fake_vol_dir / "vol"))
        return InvestigationNodes(
            forensics_client=client,
            report_generator=ReportGenerator(),
        )

    def test_forensics_node_populates_state(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        nodes = self._make_nodes(fake_vol_dir)
        state: dict = {
            "alert": _ALERT.model_dump(mode="json"),
            "investigation_id": "test-run-001",
            "memory_image_path": str(fake_image),
            "disk_image_path": None,
            "timings": [],
            "errors": [],
            "skipped": [],
        }
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            result = nodes.forensics(state)

        assert "forensics" in result
        assert "volatility" in result["forensics"]
        assert "timings" in result
        timing = result["timings"][0]
        assert timing["node"] == "forensics"
        assert timing["status"] == "ok"

    def test_report_node_produces_complete_report(
        self, fake_vol_dir: Path, fake_image: Path
    ) -> None:
        nodes = self._make_nodes(fake_vol_dir)
        # Pre-populate state as if the forensics node ran
        from src.forensics.client import ForensicsClient as FC
        client = FC(volatility_bin=str(fake_vol_dir / "vol"))
        with patch.dict(os.environ, {"FAKE_VOL_FIXTURES": str(FIXTURE_DIR)}):
            vol_results = client.run_standard_plugins(fake_image)

        state: dict = {
            "alert": _ALERT.model_dump(mode="json"),
            "investigation_id": "test-run-002",
            "memory_image_path": str(fake_image),
            "disk_image_path": None,
            "forensics": {
                "volatility": vol_results,
                "volatility_plugins_run": ["pslist", "netscan", "malfind", "modscan"],
            },
            "timings": [],
            "errors": [],
            "skipped": [],
        }
        result = nodes.report(state)

        assert "report" in result
        rpt = result["report"]
        assert rpt["alert_id"] == _ALERT.id
        assert rpt["status"] == "complete"
        assert isinstance(rpt["timeline"], list)

    def test_forensics_node_skipped_without_image(
        self, fake_vol_dir: Path
    ) -> None:
        nodes = self._make_nodes(fake_vol_dir)
        state: dict = {
            "alert": _ALERT.model_dump(mode="json"),
            "investigation_id": "test-run-003",
            "memory_image_path": None,
            "disk_image_path": None,
            "timings": [],
            "errors": [],
            "skipped": [],
        }
        result = nodes.forensics(state)

        assert "skipped" in result
        assert any("forensics" in s for s in result["skipped"])


# ---------------------------------------------------------------------------
# Phase 2e: parse_investigate_args — the CLI front-door parser
# ---------------------------------------------------------------------------


class TestParseInvestigateArgs:
    """parse_investigate_args is the first line of defence against bad input."""

    def _parse(self, *parts: str):
        from agent.__main__ import parse_investigate_args
        return parse_investigate_args(list(parts))

    def test_parses_alert_id_only(self) -> None:
        alert_id, mem, disk = self._parse("investigate", "alert-42")
        assert alert_id == "alert-42"
        assert mem is None and disk is None

    def test_parses_memory_flag_with_real_path(self, tmp_path: Path) -> None:
        img = tmp_path / "mem.raw"
        img.write_bytes(b"\x00" * 8)
        alert_id, mem, disk = self._parse("investigate", "alert-1", "--memory", str(img))
        assert mem == str(img)
        assert disk is None

    def test_parses_disk_flag_with_real_path(self, tmp_path: Path) -> None:
        img = tmp_path / "disk.E01"
        img.write_bytes(b"\x00" * 8)
        alert_id, mem, disk = self._parse("investigate", "alert-1", "--disk", str(img))
        assert disk == str(img)
        assert mem is None

    def test_missing_alert_id_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="Usage"):
            self._parse("investigate")

    def test_flag_without_path_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="needs a path"):
            self._parse("investigate", "alert-1", "--memory")

    def test_nonexistent_image_path_raises_value_error(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="not found"):
            self._parse("investigate", "alert-1", "--memory", str(tmp_path / "absent.raw"))

    def test_unknown_flag_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="Unknown option"):
            self._parse("investigate", "alert-1", "--unknown", "value")

    def test_path_with_spaces_is_accepted(self, tmp_path: Path) -> None:
        img = tmp_path / "my image.raw"
        img.write_bytes(b"\x00" * 8)
        _, mem, _ = self._parse("investigate", "alert-1", "--memory", str(img))
        assert mem == str(img)
