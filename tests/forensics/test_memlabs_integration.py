"""Optional integration test. Set FORENSICS_TEST_IMAGE_PATH to a MemLabs image."""

import os
from pathlib import Path

import pytest

from src.forensics.client import ForensicsClient, STANDARD_PLUGINS


@pytest.fixture
def memlabs_image_path() -> Path:
    configured = os.environ.get("FORENSICS_TEST_IMAGE_PATH")
    if not configured or not Path(configured).is_file():
        pytest.skip("MemLabs image unavailable; set FORENSICS_TEST_IMAGE_PATH to run forensic integration tests")
    return Path(configured)


@pytest.mark.forensics_integration
def test_memlabs_standard_plugins_return_rows(memlabs_image_path: Path):
    results = ForensicsClient().run_standard_plugins(memlabs_image_path)

    assert set(results) == set(STANDARD_PLUGINS)
    assert all(isinstance(rows, list) for rows in results.values())
