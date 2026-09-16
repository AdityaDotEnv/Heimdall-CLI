"""Structured result from disk-image forensic extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DiskForensicResult:
    """Evidence recovered from one disk image.

    Values remain dictionaries so filesystem and browser-specific metadata is
    retained without forcing one operating-system schema.
    """

    image_path: str
    deleted_files: list[dict[str, Any]] = field(default_factory=list)
    browser_history: list[dict[str, Any]] = field(default_factory=list)
    recently_accessed_files: list[dict[str, Any]] = field(default_factory=list)
    usb_artifacts: list[dict[str, Any]] = field(default_factory=list)
