"""Optional integration test. Set FORENSICS_TEST_IMAGE_PATH to a MemLabs image.

MemLabs images are known-bad Windows memory captures, so a healthy run must
return real process rows and malfind findings that still carry the columns
:func:`parse_malfind` depends on.  That is what catches Volatility column
renames, which is the failure mode most likely to break this layer silently.
"""

import os
from pathlib import Path

import pytest

from src.forensics.client import (
    STANDARD_PLUGINS,
    ForensicsClient,
    detect_fileless_indicators,
    parse_malfind,
)


@pytest.fixture(scope="module")
def memlabs_image_path() -> Path:
    configured = os.environ.get("FORENSICS_TEST_IMAGE_PATH")
    if not configured or not Path(configured).is_file():
        pytest.skip("MemLabs image unavailable; set FORENSICS_TEST_IMAGE_PATH to run forensic integration tests")
    return Path(configured)


@pytest.fixture(scope="module")
def results(memlabs_image_path: Path) -> dict[str, list[dict]]:
    return ForensicsClient().run_standard_plugins(memlabs_image_path)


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
