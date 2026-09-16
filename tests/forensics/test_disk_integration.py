"""Optional disk integration. Set DISK_FORENSICS_TEST_IMAGE_PATH to a challenge image."""

import os
from pathlib import Path

import pytest

from src.forensics.disk import DiskForensicsClient
from src.models import DiskForensicResult


@pytest.fixture
def disk_challenge_image_path() -> Path:
    configured = os.environ.get("DISK_FORENSICS_TEST_IMAGE_PATH")
    if not configured or not Path(configured).is_file():
        pytest.skip("disk challenge image unavailable; set DISK_FORENSICS_TEST_IMAGE_PATH to run disk integration tests")
    return Path(configured)


@pytest.mark.forensics_integration
def test_disk_challenge_image_extracts_structured_result(disk_challenge_image_path: Path):
    result = DiskForensicsClient().analyze(disk_challenge_image_path)

    assert isinstance(result, DiskForensicResult)
    assert result.image_path == str(disk_challenge_image_path)
    assert isinstance(result.deleted_files, list)
    assert isinstance(result.browser_history, list)
    assert isinstance(result.recently_accessed_files, list)
    assert isinstance(result.usb_artifacts, list)
