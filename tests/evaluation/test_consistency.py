"""tests/evaluation/test_consistency.py — Regression tests for consistency checking."""

from __future__ import annotations

import json
from pathlib import Path

try:
    import pytest
except ImportError:
    pytest = None  # Portable fallback

from scripts.check_consistency import (
    audit_cnn_consistency,
    audit_lstm_consistency,
    check_lfs_tracking,
)


def test_check_lfs_tracking_nonexistent(tmp_path: Path):
    res = check_lfs_tracking(tmp_path / "nonexistent.pt")
    assert res["exists"] is False
    assert res["is_lfs_pointer"] is False


def test_check_lfs_tracking_real_binary(tmp_path: Path):
    p = tmp_path / "model.bin"
    p.write_bytes(b"\x00\x01\x02\x03" * 100)
    res = check_lfs_tracking(p)
    assert res["exists"] is True
    assert res["is_lfs_pointer"] is False
    assert res["size_bytes"] == 400


def test_check_lfs_tracking_lfs_pointer(tmp_path: Path):
    p = tmp_path / "pointer.bin"
    content = (
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:4d7a214614ab2935c943f9e3eedf42d5862b479b8d4d150d05fb7b4ae577f45e\n"
        b"size 12345\n"
    )
    p.write_bytes(content)
    res = check_lfs_tracking(p)
    assert res["exists"] is True
    assert res["is_lfs_pointer"] is True


def test_audit_lstm_consistency_shipped():
    # Shipped repository components must pass without fatal errors
    errors = audit_lstm_consistency()
    assert errors == []


def test_audit_cnn_consistency_shipped():
    # Shipped repository components must pass without fatal errors
    errors = audit_cnn_consistency()
    assert errors == []
