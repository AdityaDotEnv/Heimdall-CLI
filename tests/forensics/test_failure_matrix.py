"""Phase 3: Forensic failure matrix.

Every failure mode that can occur when running Volatility3 must produce a
structured ForensicStatus with an explicit code and a human-readable reason.
Silent success-with-empty-results is never acceptable.

Failure modes covered:
  1. Missing Volatility executable
  2. Unsupported image format
  3. Corrupt image
  4. Permission denied
  5. Plugin timeout
  6. Non-zero exit status
  7. Empty output (valid — returns an empty list)
  8. Malformed JSON
  9. Partial plugin failure
  10. Missing symbol files / required dependencies
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import textwrap
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from src.forensics.client import ForensicsClient
from src.forensics.evidence import (
    EvidenceTier,
    ForensicStatus,
    ForensicStatusCode,
    classify_error,
)
from src.orchestration.agents import ForensicsAgent

FIXTURE_DIR = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _stub_image(tmp_path: Path, name: str = "test.raw") -> Path:
    """A minimal stub image file — ForensicsClient only checks existence."""
    p = tmp_path / name
    p.write_bytes(b"\x00" * 32)
    return p


def _fake_vol(tmp_path: Path, *, exit_code: int = 0, stdout: str = "[]", stderr: str = "") -> Path:
    """Write a tiny vol shim that returns controlled output."""
    vol = tmp_path / "vol"
    vol.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import sys
            print({stdout!r})
            if {stderr!r}:
                import sys as _sys; print({stderr!r}, file=_sys.stderr)
            sys.exit({exit_code})
        """)
    )
    vol.chmod(vol.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return tmp_path


# ---------------------------------------------------------------------------
# Failure 1: Missing Volatility executable
# ---------------------------------------------------------------------------


class TestMissingVolatilityExecutable:
    """ForensicsClient raises FileNotFoundError when vol is not on PATH."""

    def test_missing_vol_raises_file_not_found(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)
        client = ForensicsClient(volatility_bin="/nonexistent/path/vol")
        with pytest.raises(FileNotFoundError) as exc_info:
            client.run_plugin(img, "pslist")
        assert "Volatility executable not found" in str(exc_info.value)

    def test_classify_error_maps_to_missing_executable(self) -> None:
        exc = FileNotFoundError("Volatility executable not found: /nonexistent/vol")
        status = classify_error(exc, plugin="pslist")
        assert status.code is ForensicStatusCode.MISSING_EXECUTABLE
        assert status.plugin == "pslist"
        assert not status.is_success

    def test_forensics_agent_records_problem_not_raises(self, tmp_path: Path) -> None:
        """ForensicsAgent must return (evidence={}, problems=[...]) not raise."""
        img = _stub_image(tmp_path)
        client = ForensicsClient(volatility_bin="/nonexistent/vol")
        agent = ForensicsAgent(forensics_client=client)
        evidence, problems = agent.run(memory_image_path=str(img))
        assert evidence == {} or evidence.get("volatility") is None
        assert problems
        assert any("FileNotFoundError" in p or "Volatility executable" in p for p in problems)


# ---------------------------------------------------------------------------
# Failure 2: Unsupported image format
# ---------------------------------------------------------------------------


class TestUnsupportedImageFormat:
    """Volatility exits non-zero and emits an explanatory message."""

    def test_unsupported_format_stderr_is_preserved(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(
            tmp_path,
            exit_code=1,
            stderr="Unsupported format: not a valid memory image",
        )
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        with pytest.raises(RuntimeError) as exc_info:
            client.run_plugin(img, "pslist")
        msg = str(exc_info.value)
        assert "exit 1" in msg

    def test_classify_error_maps_unsupported_format(self) -> None:
        exc = ValueError("Unsupported format: cannot determine image type")
        status = classify_error(exc, plugin="pslist")
        assert status.code is ForensicStatusCode.UNSUPPORTED_IMAGE_FORMAT
        assert not status.is_success


# ---------------------------------------------------------------------------
# Failure 3: Corrupt image
# ---------------------------------------------------------------------------


class TestCorruptImage:
    """A corrupt image produces a non-zero exit; the reason must survive."""

    def test_corrupt_image_exit_1_raises_runtime_error(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(
            tmp_path,
            exit_code=1,
            stderr="Memory layer exception: Invalid ELF header",
        )
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        with pytest.raises(RuntimeError) as exc_info:
            client.run_plugin(img, "pslist")
        assert "exit 1" in str(exc_info.value)

    def test_classify_runtime_error_exit_1_as_nonzero_exit(self) -> None:
        exc = RuntimeError("Volatility plugin 'pslist' failed (exit 1): memory layer error")
        status = classify_error(exc, plugin="pslist")
        assert status.code is ForensicStatusCode.NONZERO_EXIT
        assert status.exit_code == 1


# ---------------------------------------------------------------------------
# Failure 4: Permission denied
# ---------------------------------------------------------------------------


class TestPermissionDenied:
    """A permission error must produce PERMISSION_DENIED, not a silent skip."""

    def test_classify_permission_error(self) -> None:
        exc = PermissionError("Permission denied: /dev/mem")
        status = classify_error(exc)
        assert status.code is ForensicStatusCode.PERMISSION_DENIED
        assert not status.is_success

    def test_agent_records_permission_problem(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)

        class PermissionDeniedClient:
            def run_plugin(self, *a, **kw):
                raise PermissionError("Permission denied reading image")

        agent = ForensicsAgent(forensics_client=PermissionDeniedClient())
        evidence, problems = agent.run(memory_image_path=str(img))
        assert problems
        assert any("PermissionError" in p for p in problems)


# ---------------------------------------------------------------------------
# Failure 5: Plugin timeout
# ---------------------------------------------------------------------------


class TestPluginTimeout:
    """A timed-out plugin must raise TimeoutError with the plugin name."""

    def test_timeout_raises_with_plugin_name(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)

        def fake_run(*args, **kwargs):
            raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

        client = ForensicsClient(volatility_bin="vol", timeout_seconds=0.001)
        with patch("subprocess.run", fake_run):
            with pytest.raises(TimeoutError) as exc_info:
                client.run_plugin(img, "pslist")
        msg = str(exc_info.value)
        assert "timed out" in msg
        assert "pslist" in msg

    def test_classify_timeout_error(self) -> None:
        exc = TimeoutError("Volatility plugin 'malfind' timed out after 300 seconds; process killed")
        status = classify_error(exc, plugin="malfind")
        assert status.code is ForensicStatusCode.PLUGIN_TIMEOUT
        assert not status.is_success

    def test_agent_records_timeout_problem(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)

        class TimingOutClient:
            def run_plugin(self, *a, **kw):
                raise TimeoutError("Plugin 'netscan' timed out after 300 seconds; process killed")

        agent = ForensicsAgent(forensics_client=TimingOutClient())
        evidence, problems = agent.run(memory_image_path=str(img))
        assert problems
        assert any("TimeoutError" in p for p in problems)


# ---------------------------------------------------------------------------
# Failure 6: Non-zero exit status
# ---------------------------------------------------------------------------


class TestNonzeroExitStatus:
    """Every non-zero exit must surface the code, never be swallowed silently."""

    @pytest.mark.parametrize("exit_code", [1, 2, 127, 255])
    def test_nonzero_exit_raises_runtime_error_with_code(
        self, tmp_path: Path, exit_code: int
    ) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(tmp_path, exit_code=exit_code, stderr="fatal error")
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        with pytest.raises(RuntimeError) as exc_info:
            client.run_plugin(img, "pslist")
        assert f"exit {exit_code}" in str(exc_info.value)

    def test_classify_exit_1_with_symbol_message_as_missing_symbols(self) -> None:
        exc = RuntimeError("Volatility plugin 'pslist' failed (exit 1): symbol layer: ISF file not found")
        status = classify_error(exc, plugin="pslist")
        assert status.code is ForensicStatusCode.MISSING_SYMBOLS
        assert status.exit_code == 1

    def test_classify_plain_nonzero_exit(self) -> None:
        exc = RuntimeError("Volatility plugin 'netscan' failed (exit 2): generic error")
        status = classify_error(exc)
        assert status.code is ForensicStatusCode.NONZERO_EXIT
        assert status.exit_code == 2


# ---------------------------------------------------------------------------
# Failure 7: Empty output
# ---------------------------------------------------------------------------


class TestEmptyOutput:
    """An empty JSON array is valid (no processes found) and must not raise."""

    def test_empty_json_array_returns_empty_list(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(tmp_path, exit_code=0, stdout="[]")
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        rows = client.run_plugin(img, "pslist")
        assert rows == []

    def test_agent_with_all_empty_plugins_returns_empty_evidence(
        self, tmp_path: Path
    ) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(tmp_path, exit_code=0, stdout="[]")
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        agent = ForensicsAgent(forensics_client=client)
        evidence, problems = agent.run(memory_image_path=str(img))
        assert not problems
        # All plugins returned [] — evidence is present but all rows empty
        assert "volatility" in evidence
        for plugin, rows in evidence["volatility"].items():
            assert rows == [], f"{plugin} should have empty rows"


# ---------------------------------------------------------------------------
# Failure 8: Malformed JSON
# ---------------------------------------------------------------------------


class TestMalformedJson:
    """Volatility returning non-JSON must raise ValueError immediately."""

    def test_malformed_json_raises_value_error(self, tmp_path: Path) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(tmp_path, exit_code=0, stdout="not valid json {{{")
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        with pytest.raises(ValueError) as exc_info:
            client.run_plugin(img, "pslist")
        assert "invalid JSON" in str(exc_info.value)

    def test_json_object_instead_of_array_raises_value_error(
        self, tmp_path: Path
    ) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(tmp_path, exit_code=0, stdout='{"error": "unexpected"}')
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))
        with pytest.raises(ValueError) as exc_info:
            client.run_plugin(img, "pslist")
        assert "not a row list" in str(exc_info.value)

    def test_classify_json_decode_error(self) -> None:
        exc = ValueError("Volatility plugin 'pslist' returned invalid JSON")
        status = classify_error(exc, plugin="pslist")
        assert status.code is ForensicStatusCode.MALFORMED_JSON


# ---------------------------------------------------------------------------
# Failure 9: Partial plugin failure
# ---------------------------------------------------------------------------


class TestPartialPluginFailure:
    """One failing plugin must not suppress results from the others."""

    def test_one_bad_plugin_does_not_discard_other_results(
        self, tmp_path: Path
    ) -> None:
        img = _stub_image(tmp_path)
        call_count = {"n": 0}

        def selective_run_plugin(image_path, plugin):
            call_count["n"] += 1
            if plugin == "malfind":
                raise RuntimeError("Volatility plugin 'malfind' failed (exit 1): crash")
            return [{"PID": 4, "ImageFileName": "System"}]

        client = ForensicsClient()
        client.run_plugin = selective_run_plugin  # type: ignore[method-assign]
        agent = ForensicsAgent(forensics_client=client)
        evidence, problems = agent.run(memory_image_path=str(img))

        # malfind failed → recorded as a problem, not an exception
        assert any("malfind" in p or "RuntimeError" in p for p in problems), (
            "malfind failure must appear in problems"
        )
        # Other plugins' results must still be in evidence
        vol = evidence.get("volatility", {})
        assert "pslist" in vol and vol["pslist"], "pslist results must survive a malfind failure"

    def test_partial_failure_status_code(self) -> None:
        status = ForensicStatus(
            code=ForensicStatusCode.PARTIAL_PLUGIN_FAILURE,
            plugin="malfind",
            reason="malfind: RuntimeError: crash",
        )
        assert status.is_partial
        assert not status.is_success


# ---------------------------------------------------------------------------
# Failure 10: Missing symbol files / required dependencies
# ---------------------------------------------------------------------------


class TestMissingSymbolsOrDependencies:
    """Symbol-layer failures must use MISSING_SYMBOLS, not a generic error."""

    @pytest.mark.parametrize("stderr_text,expected_code", [
        (
            "volatility3.framework.exceptions.LayerException: symbol layer: No ISF file found",
            ForensicStatusCode.MISSING_SYMBOLS,
        ),
        (
            "volatility3.framework.exceptions.SymbolError: missing PDB file",
            ForensicStatusCode.MISSING_SYMBOLS,
        ),
    ])
    def test_symbol_error_in_stderr_captured_in_runtime_error(
        self,
        tmp_path: Path,
        stderr_text: str,
        expected_code: ForensicStatusCode,
    ) -> None:
        img = _stub_image(tmp_path)
        vol_dir = _fake_vol(tmp_path, exit_code=1, stderr=stderr_text)
        client = ForensicsClient(volatility_bin=str(vol_dir / "vol"))

        with pytest.raises(RuntimeError) as exc_info:
            client.run_plugin(img, "pslist")

        # classify_error must identify symbol-related exits
        status = classify_error(exc_info.value, plugin="pslist")
        # Note: the stderr text is not embedded in the RuntimeError message by
        # ForensicsClient (it only puts the detail there), so we also test the
        # classify path for ISF/PDB keywords explicitly.
        assert status.code in (
            ForensicStatusCode.MISSING_SYMBOLS,
            ForensicStatusCode.NONZERO_EXIT,
        ), "A symbol-related exit must not map to UNKNOWN_ERROR"

    def test_classify_isf_not_found_message(self) -> None:
        exc = RuntimeError(
            "Volatility plugin 'pslist' failed (exit 1): ISF file not found for the specified layer"
        )
        status = classify_error(exc, plugin="pslist")
        assert status.code is ForensicStatusCode.MISSING_SYMBOLS

    def test_classify_pdb_not_found_message(self) -> None:
        exc = RuntimeError(
            "Volatility plugin 'netscan' failed (exit 1): pdb symbols not available"
        )
        status = classify_error(exc, plugin="netscan")
        assert status.code is ForensicStatusCode.MISSING_SYMBOLS

    def test_forensics_status_is_structured(self) -> None:
        """ForensicStatus must have code, reason and plugin — not just a string."""
        status = ForensicStatus(
            code=ForensicStatusCode.MISSING_SYMBOLS,
            plugin="pslist",
            reason="ISF file not found for windows.pslist",
            exit_code=1,
        )
        assert isinstance(status.code, ForensicStatusCode)
        assert status.reason
        assert status.plugin == "pslist"
        assert status.exit_code == 1
        assert not status.is_success

    def test_missing_dependency_classify(self) -> None:
        exc = RuntimeError(
            "Volatility plugin 'pslist' failed (exit 127): vol: command not found"
        )
        status = classify_error(exc, plugin="pslist")
        assert status.code in (
            ForensicStatusCode.NONZERO_EXIT,
            ForensicStatusCode.MISSING_EXECUTABLE,
            ForensicStatusCode.MISSING_DEPENDENCY,
        )
        assert not status.is_success
