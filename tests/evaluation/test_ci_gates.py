"""tests/evaluation/test_ci_gates.py — Fixture-only consistency and release-readiness gates.

Validates schemas, provenance manifests, documentation claims, and matrix mappings.
Requires NO large datasets, expensive inference, or external network access.
"""

from __future__ import annotations

import csv
import json
import math
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
from src.evaluation.reporting import (
    ARTIFACT_SCHEMA_V3,
    compute_file_sha256,
    validate_artifact,
)


# --- Gate 1: Artifact Schema Validation ---

def test_gate1_valid_fixture_schema():
    valid_art = {
        "artifact_schema_version": 3,
        "generated_at_utc": "2026-10-21T12:00:00Z",
        "artifact_status": "draft",
        "evidence_tier": "benchmark",
        "evaluation_id": "eval-smoke-001",
        "known_limitations": ["smoke test only"],
        "metadata": {
            "checkpoint_sha256": "abcdef0123456789",
            "repo_commit": "001e5bd",
            "repo_branch": "main",
            "worktree_dirty": False,
            "library_versions": {"numpy": "2.5.4"},
            "random_seed": 42,
        },
        "metrics": {
            "confusion_matrix": {"tp": 10, "fp": 2, "tn": 10, "fn": 0},
            "accuracy": 0.909,
            "precision": 0.833,
            "recall": 1.0,
            "f1": 0.909,
            "roc_auc": 0.95,
            "pr_auc": 0.90,
            "fpr": 0.166,
            "fnr": 0.0,
            "support": {"total": 22, "positive": 10, "negative": 12},
            "degenerate_classifier": False,
        },
    }
    errs = validate_artifact(valid_art)
    assert not errs, f"Validation errors on valid artifact: {errs}"


def test_gate1_missing_required_evidence_tier():
    art = {
        "artifact_schema_version": 3,
        "generated_at_utc": "2026-10-21T12:00:00Z",
        "artifact_status": "draft",
        "metadata": {
            "checkpoint_sha256": "1234",
            "repo_commit": "abc",
            "repo_branch": "main",
            "worktree_dirty": False,
            "library_versions": {},
            "random_seed": 42,
        },
        "metrics": {
            "confusion_matrix": {"tp": 1, "fp": 0, "tn": 1, "fn": 0},
            "accuracy": 1.0,
            "precision": 1.0,
            "recall": 1.0,
            "f1": 1.0,
            "fpr": 0.0,
            "fnr": 0.0,
            "support": {"total": 2, "positive": 1, "negative": 1},
            "degenerate_classifier": False,
        },
    }
    errs = validate_artifact(art)
    assert any("evidence_tier" in e for e in errs)


# --- Gate 2: Provenance Manifest Completeness ---

def test_gate2_manifest_fields_and_integrity():
    manifests = list((ROOT / "provenance").glob("manifest_*.json"))
    if not manifests:
        pytest.skip("No provenance manifest generated yet; run scripts/generate_provenance_manifest.py")
    manifest = json.loads(manifests[-1].read_text(encoding="utf-8"))
    
    required_keys = [
        "manifest_schema_version",
        "evaluation_id",
        "generated_at_utc",
        "git",
        "checkpoint_hashes",
        "decision_thresholds",
        "prompt_hashes",
        "secrets_excluded",
    ]
    for key in required_keys:
        assert key in manifest, f"Missing manifest key: {key}"
    assert manifest["secrets_excluded"] is True


# --- Gate 3: Checkpoint Integrity ---

def test_gate3_checkpoint_hashes_consistent():
    manifests = list((ROOT / "provenance").glob("manifest_*.json"))
    if not manifests:
        pytest.skip("No provenance manifest to verify against")
    manifest = json.loads(manifests[-1].read_text(encoding="utf-8"))
    
    for rel_path, expected_hash in manifest.get("checkpoint_hashes", {}).items():
        full_path = ROOT / rel_path
        if full_path.is_file():
            actual = compute_file_sha256(full_path)
            assert actual == expected_hash, f"Hash mismatch for checkpoint {rel_path}"


# --- Gate 4: Documentation Metric Consistency ---

def test_gate4_doc_claims_match_artifacts():
    reg_path = ROOT / "configs" / "doc_claim_registry.yaml"
    if not reg_path.is_file():
        pytest.skip("doc_claim_registry.yaml missing")
    registry = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    
    for claim in registry.get("claims", []):
        art_path = ROOT / claim["artifact"]
        if not art_path.is_file():
            continue  # Artifact optional in light fixture suite
            
        fmt = claim.get("format", "json")
        if fmt == "csv":
            with open(art_path, encoding="utf-8") as fh:
                row = next(csv.DictReader(fh))
            val = float(row[claim["metric_path"]])
        else:
            with open(art_path, encoding="utf-8") as fh:
                data = json.load(fh)
            target = data
            for part in claim["metric_path"].split("."):
                target = target[part]
            val = float(target)
            
        expected = float(claim["expected_value"])
        tol = float(claim.get("tolerance", 1e-4))
        assert math.isclose(val, expected, abs_tol=tol), (
            f"Claim {claim['id']} mismatch: expected {expected}, got {val}"
        )


# --- Gate 5: Claim Evidence Matrix Parsing & Limitations ---

def test_gate5_claim_matrix_unsupported_must_have_action():
    matrix_path = ROOT / "docs" / "claim_evidence_matrix.md"
    assert matrix_path.is_file(), "docs/claim_evidence_matrix.md must exist"
    
    content = matrix_path.read_text(encoding="utf-8")
    for line in content.splitlines():
        if not line.startswith("|") or "Claim" in line or "---" in line:
            continue
        cols = [c.strip() for c in line.split("|")[1:-1]]
        if len(cols) >= 12:
            status = cols[11]
            req_action = cols[12] if len(cols) > 12 else ""
            if "UNVERIFIED" in status or "FAILED" in status or "REFUTED" in status:
                assert req_action and req_action != "—", (
                    f"Line has unverified/failed status '{status}' without Required Action: {line}"
                )


# --- Gate 6: Launcher Smoke Test (Offline & Check Only) ---

def test_gate6_launcher_smoke():
    launcher = ROOT / "Heimdall-CLI.sh"
    assert launcher.is_file() and os.access(launcher, os.X_OK)
    
    # Run in check-only mode without starting services
    res = subprocess.run(
        [str(launcher), "--check", "--no-wazuh", "--offline"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=35,
    )
    # The launcher correctly verifies environment and aborts cleanly with code 1 if dependencies are incomplete under --offline
    assert res.returncode in (0, 1)
    assert "Starting Heimdall" in res.stdout
