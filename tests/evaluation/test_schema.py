"""tests/evaluation/test_schema.py — Unit tests for reporting and Schema v3 validation."""

from __future__ import annotations

import json
from pathlib import Path

try:
    import pytest
except ImportError:
    pytest = None

from src.evaluation.reporting import (
    ARTIFACT_SCHEMA_V3,
    compute_file_sha256,
    get_library_versions,
    validate_artifact,
    write_artifact,
)


def _build_valid_artifact() -> dict:
    return {
        "artifact_schema_version": 3,
        "generated_at_utc": "2026-10-12T12:00:00Z",
        "artifact_status": "draft",
        "evidence_tier": "benchmark",
        "evaluation_id": "test-eval-123",
        "evaluation_mode": "nsl_kdd_benchmark",
        "claim_scope": "benchmark_only",
        "claim_statement": "Held-out test set benchmark score.",
        "known_limitations": ["Benchmark only"],
        "metadata": {
            "dataset_name": "NSL-KDD",
            "dataset_sha256": "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84",
            "checkpoint_path": "models/lstm/lstm_threat_model.keras",
            "checkpoint_sha256": "584f49afd9c9fd471ba7e511e2545f559f5e5807f8e3255212b5ef6a26e77012",
            "config_path": "configs/eval_splits.yaml",
            "config_sha256": "abcdef1234567890",
            "script_path": "scripts/eval_lstm.py",
            "script_sha256": "123456abcdef7890",
            "repo_commit": "abcdef123456",
            "repo_branch": "main",
            "worktree_dirty": False,
            "library_versions": {"numpy": "1.26.4"},
            "random_seed": 42,
            "split_manifest_hash": "aabbccddeeff",
        },
        "metrics": {
            "confusion_matrix": {"tp": 100, "fp": 5, "tn": 95, "fn": 0},
            "accuracy": 0.975,
            "precision": 0.952,
            "recall": 1.0,
            "f1": 0.975,
            "roc_auc": 0.99,
            "pr_auc": 0.98,
            "fpr": 0.05,
            "fnr": 0.0,
            "support": {"total": 200, "positive": 100, "negative": 100},
            "degenerate_classifier": False,
        },
    }


def test_valid_artifact_passes():
    art = _build_valid_artifact()
    errs = validate_artifact(art)
    assert errs == []


def test_missing_required_fields():
    art = _build_valid_artifact()
    del art["metrics"]
    errs = validate_artifact(art)
    assert len(errs) > 0


def test_missing_metadata_fields():
    art = _build_valid_artifact()
    del art["metadata"]["checkpoint_sha256"]
    errs = validate_artifact(art)
    assert len(errs) > 0


def test_authoritative_with_dirty_worktree():
    art = _build_valid_artifact()
    art["artifact_status"] = "authoritative"
    art["metadata"]["worktree_dirty"] = True
    errs = validate_artifact(art)
    assert any("worktree_dirty" in e for e in errs)


def test_write_artifact_downgrades_to_draft(tmp_path: Path, monkeypatch):
    art = _build_valid_artifact()
    out_file = tmp_path / "result.json"

    monkeypatch.setattr("src.evaluation.reporting.get_git_info", lambda: {
        "commit": "abc", "branch": "main", "describe": "v1.0", "worktree_dirty": True
    })

    written = write_artifact(art, out_file, authoritative=True)
    assert written.exists()

    with open(written) as fh:
        loaded = json.load(fh)
    assert loaded["artifact_status"] == "draft"


def test_write_artifact_valid(tmp_path: Path, monkeypatch):
    art = _build_valid_artifact()
    out_file = tmp_path / "valid_result.json"

    monkeypatch.setattr("src.evaluation.reporting.get_git_info", lambda: {
        "commit": "abc", "branch": "main", "describe": "v1.0", "worktree_dirty": False
    })

    written = write_artifact(art, out_file, authoritative=True)
    assert written.exists()

    with open(written) as fh:
        loaded = json.load(fh)
    assert loaded["artifact_status"] == "authoritative"


def test_compute_file_sha256(tmp_path: Path):
    f = tmp_path / "sample.txt"
    f.write_text("hello heimdall\n", encoding="utf-8")
    h = compute_file_sha256(f)
    assert len(h) == 64
    assert h == compute_file_sha256(f)


def test_degenerate_classifier_mismatch():
    art = _build_valid_artifact()
    # tn=0 makes it degenerate, but claim degenerate_classifier=False
    art["metrics"]["confusion_matrix"]["tn"] = 0
    art["metrics"]["degenerate_classifier"] = False
    errs = validate_artifact(art)
    assert any("degenerate_classifier" in e for e in errs)


def test_schema_v3_constant():
    assert isinstance(ARTIFACT_SCHEMA_V3, dict)
    assert "properties" in ARTIFACT_SCHEMA_V3


def test_get_library_versions():
    libs = get_library_versions()
    assert "numpy" in libs
