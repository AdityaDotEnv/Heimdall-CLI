"""Optional disk integration. Set DISK_FORENSICS_TEST_IMAGE_PATH to a challenge image.

A forensic challenge image is built to contain recoverable evidence, so a
healthy run must actually recover some.  Asserting only that the categories
are lists would pass against an extractor that silently returns nothing,
which is the failure mode worth catching here.
"""

import os
from pathlib import Path

import pytest

# src.forensics.disk requires pyewf (libewf-python), a C extension that needs
# the libewf-dev system package.  These tests are classified as integration
# tests (they also require DISK_FORENSICS_TEST_IMAGE_PATH) and are skipped in
# any environment where the native library is not present.
pytest.importorskip("pyewf", reason="pyewf not installed (apt install libewf-dev && pip install libewf-python)")

from src.forensics.disk import DiskForensicsClient
from src.models import DiskForensicResult


@pytest.fixture(scope="module")
def disk_challenge_image_path() -> Path:
    configured = os.environ.get("DISK_FORENSICS_TEST_IMAGE_PATH")
    if not configured or not Path(configured).is_file():
        pytest.skip("disk challenge image unavailable; set DISK_FORENSICS_TEST_IMAGE_PATH to run disk integration tests")
    return Path(configured)


@pytest.fixture(scope="module")
def result(disk_challenge_image_path: Path) -> DiskForensicResult:
    """Analysing a real image is slow; do it once for the whole module."""
    return DiskForensicsClient().analyze(disk_challenge_image_path)


@pytest.mark.forensics_integration
def test_disk_challenge_image_extracts_structured_result(result, disk_challenge_image_path):
    assert isinstance(result, DiskForensicResult)
    assert result.image_path == str(disk_challenge_image_path)
    assert isinstance(result.deleted_files, list)
    assert isinstance(result.browser_history, list)
    assert isinstance(result.recently_accessed_files, list)
    assert isinstance(result.usb_artifacts, list)


@pytest.mark.forensics_integration
def test_disk_challenge_image_recovers_some_evidence(result):
    """A challenge image with no recoverable evidence in any category means
    the filesystem walk failed, not that the image was clean."""
    recovered = (
        len(result.deleted_files)
        + len(result.browser_history)
        + len(result.recently_accessed_files)
        + len(result.usb_artifacts)
    )
    assert recovered > 0, "no evidence recovered from a challenge image; the walk likely failed"


@pytest.mark.forensics_integration
def test_recovered_entries_never_leak_the_tsk_handle(result):
    """The live pytsk3 object is an internal detail and must not escape into
    a result the caller may serialise."""
    for category in (result.deleted_files, result.recently_accessed_files):
        for entry in category:
            assert "entry" not in entry


@pytest.mark.forensics_integration
def test_browser_history_timestamps_are_normalised(result):
    if not result.browser_history:
        pytest.skip("this image has no browser history; nothing to assert about timestamps")

    for record in result.browser_history:
        assert "last_visit" in record          # raw value preserved
        assert "last_visit_utc" in record      # comparable across browsers
