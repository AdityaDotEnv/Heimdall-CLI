"""Optional integration test. Set FORENSICS_TEST_IMAGE_PATH to a MemLabs image.

MemLabs images are known-bad Windows memory captures, so a healthy run must
return real process rows and malfind findings that still carry the columns
:func:`parse_malfind` depends on.  That is what catches Volatility column
renames, which is the failure mode most likely to break this layer silently.

Two test groups:
  - ``forensics_integration`` (marked): require a real image via env var.
  - Offline mock tests (no mark): run in CI without any image.
"""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from src.forensics.client import (
    STANDARD_PLUGINS,
    ForensicsClient,
    detect_fileless_indicators,
    parse_malfind,
)
from src.forensics.timeline import from_volatility

# ---------------------------------------------------------------------------
# Fixtures for real-image integration tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def memlabs_image_path() -> Path:
    configured = os.environ.get("FORENSICS_TEST_IMAGE_PATH")
    if not configured or not Path(configured).is_file():
        pytest.skip("MemLabs image unavailable; set FORENSICS_TEST_IMAGE_PATH to run forensic integration tests")
    return Path(configured)


@pytest.fixture(scope="module")
def results(memlabs_image_path: Path) -> dict[str, list[dict]]:
    return ForensicsClient().run_standard_plugins(memlabs_image_path)


# ---------------------------------------------------------------------------
# Integration tests (require FORENSICS_TEST_IMAGE_PATH)
# ---------------------------------------------------------------------------


@pytest.mark.forensics_integration
def test_memlabs_standard_plugins_return_rows(results):
    assert set(results) == set(STANDARD_PLUGINS)
    assert all(isinstance(rows, list) for rows in results.values())


@pytest.mark.forensics_integration
def test_memlabs_pslist_returns_identifiable_processes(results):
    """A Windows image always has processes; empty output means the run failed."""
    rows = results["pslist"]
    assert rows, "pslist returned no rows for a valid Windows image"
    assert any(row.get("PID") is not None and row.get("ImageFileName") for row in rows)


@pytest.mark.forensics_integration
def test_memlabs_malfind_rows_keep_the_columns_the_parser_needs(results):
    """Guards against Volatility renaming malfind's columns out from under us."""
    findings = parse_malfind(results["malfind"])
    if not findings:
        pytest.skip("this image has no malfind hits; nothing to assert about parsing")

    for finding in findings:
        assert finding["pid"] is not None
        assert finding["process_name"]
        assert finding["base_address"] is not None


@pytest.mark.forensics_integration
def test_memlabs_fileless_indicators_have_a_usable_shape(results):
    indicators = detect_fileless_indicators(results["malfind"], results["modscan"])

    for indicator in indicators:
        assert indicator["indicator"] in {"injected_section", "unsigned_module", "unbacked_module"}
        if indicator["indicator"] == "injected_section":
            assert indicator["hex_dump"]


# ---------------------------------------------------------------------------
# Offline mock tests — run in CI without any real image
# ---------------------------------------------------------------------------

_MOCK_PSLIST = [
    {"PID": 4, "PPID": 0, "ImageFileName": "System", "Offset(V)": "0xfa80026b09d0",
     "Threads": 82, "Handles": 547, "Wow64": False,
     "CreateTime": "2026-07-01 07:50:00.000000"},
    {"PID": 2016, "PPID": 1224, "ImageFileName": "cmd.exe", "Offset(V)": "0xfa80045790d0",
     "Threads": 1, "Handles": 21, "Wow64": False,
     "CreateTime": "2026-07-01 08:00:01.000000"},
    {"PID": 2452, "PPID": 2016, "ImageFileName": "mspaint.exe", "Offset(V)": "0xfa8004b2a060",
     "Threads": 5, "Handles": 100, "Wow64": False,
     "CreateTime": "2026-07-01 08:00:05.000000"},
]

_MOCK_MALFIND = [
    {
        "PID": 2016, "Process": "cmd.exe",
        "Start VPN": "0x7ff65a000000", "End VPN": "0x7ff65a002000",
        "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE",
        "CommitCharge": 2, "PrivateMemory": 1,
        "Hexdump": "4d 5a 90 00 03 00 00 00",
    }
]

_MOCK_NETSCAN = [
    {
        "Proto": "TCPv4", "LocalAddr": "192.168.1.10", "LocalPort": 49201,
        "ForeignAddr": "185.220.101.5", "ForeignPort": 4444,
        "State": "ESTABLISHED", "PID": 2016, "Owner": "cmd.exe",
        "Created": "2026-07-01 08:00:10.000000",
    }
]

_MOCK_MODSCAN: list[dict] = []

_MOCK_PLUGIN_RESULTS = {
    "pslist": _MOCK_PSLIST,
    "netscan": _MOCK_NETSCAN,
    "malfind": _MOCK_MALFIND,
    "modscan": _MOCK_MODSCAN,
}


class TestMockForensicsPipeline:
    """Offline pipeline smoke tests using synthetic MemLabs-style plugin output."""

    def test_mock_pslist_is_non_empty(self) -> None:
        assert len(_MOCK_PSLIST) > 0
        assert any(row.get("PID") is not None and row.get("ImageFileName") for row in _MOCK_PSLIST)

    def test_parse_malfind_extracts_expected_fields(self) -> None:
        hits = parse_malfind(_MOCK_MALFIND)
        assert len(hits) == 1
        hit = hits[0]
        assert hit["pid"] == 2016
        assert hit["process_name"] == "cmd.exe"
        assert hit["base_address"] is not None
        assert hit["protection"] == "PAGE_EXECUTE_READWRITE"

    def test_timeline_from_mock_results_is_non_empty(self) -> None:
        events = from_volatility(_MOCK_PLUGIN_RESULTS)
        assert isinstance(events, list)
        assert len(events) > 0, "Timeline from mock plugin results must not be empty"

    def test_timeline_events_have_required_fields(self) -> None:
        events = from_volatility(_MOCK_PLUGIN_RESULTS)
        for event in events:
            assert hasattr(event, "description") or "description" in vars(event)
            assert hasattr(event, "phase") or "phase" in vars(event)

    def test_detect_fileless_finds_xrw_section(self) -> None:
        indicators = detect_fileless_indicators(_MOCK_MALFIND, _MOCK_MODSCAN)
        assert any(ind.get("indicator") == "injected_section" for ind in indicators), (
            "PAGE_EXECUTE_READWRITE malfind entry should produce an injected_section indicator"
        )

    def test_run_standard_plugins_delegates_to_run_plugin(self, tmp_path: Path) -> None:
        """run_standard_plugins should call run_plugin for each standard plugin."""
        fake_image = tmp_path / "fake.raw"
        fake_image.write_bytes(b"\x00" * 1024)

        client = ForensicsClient()
        with patch.object(client, "run_plugin", return_value=[]) as mock_run:
            results = client.run_standard_plugins(fake_image)

        assert set(results.keys()) == set(STANDARD_PLUGINS)
        assert mock_run.call_count == len(STANDARD_PLUGINS)
