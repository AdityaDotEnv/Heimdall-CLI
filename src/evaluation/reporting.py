"""src/evaluation/reporting.py — Artifact persistence, Schema v3 validation, and metadata hashing."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


def is_degenerate_classifier(cm: dict[str, int]) -> bool:
    """Return True if True Negatives == 0 or True Positives == 0."""
    return int(cm.get("tn", 0)) == 0 or int(cm.get("tp", 0)) == 0

ARTIFACT_SCHEMA_V3: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "HeimdallEvaluationArtifactV3",
    "type": "object",
    "required": [
        "artifact_schema_version",
        "generated_at_utc",
        "artifact_status",
        "evidence_tier",
        "metadata",
        "metrics",
    ],
    "properties": {
        "artifact_schema_version": {"type": "integer", "const": 3},
        "generated_at_utc": {"type": "string", "format": "date-time"},
        "artifact_status": {"type": "string", "enum": ["authoritative", "draft", "superseded"]},
        "evaluation_id": {"type": ["string", "null"]},
        "evidence_tier": {
            "type": "string",
            "enum": ["real_telemetry", "benchmark", "synthetic", "mocked", "assumed"],
        },
        "evaluation_mode": {"type": "string"},
        "claim_scope": {"type": "string"},
        "claim_statement": {"type": "string"},
        "known_limitations": {"type": ["array", "null"], "items": {"type": "string"}},
        "provenance_manifest_path": {"type": ["string", "null"]},
        "metadata": {
            "type": "object",
            "required": [
                "checkpoint_sha256",
                "repo_commit",
                "repo_branch",
                "worktree_dirty",
                "library_versions",
                "random_seed",
            ],
            "properties": {
                "dataset_name": {"type": "string"},
                "dataset_sha256": {"type": ["string", "null"]},
                "checkpoint_path": {"type": "string"},
                "checkpoint_sha256": {"type": "string"},
                "config_path": {"type": ["string", "null"]},
                "config_sha256": {"type": ["string", "null"]},
                "script_path": {"type": ["string", "null"]},
                "script_sha256": {"type": ["string", "null"]},
                "repo_commit": {"type": "string"},
                "repo_branch": {"type": "string"},
                "worktree_dirty": {"type": "boolean"},
                "library_versions": {"type": "object"},
                "random_seed": {"type": "integer"},
                "split_manifest_hash": {"type": ["string", "null"]},
            },
        },
        "metrics": {
            "type": "object",
            "required": [
                "confusion_matrix",
                "accuracy",
                "precision",
                "recall",
                "f1",
                "fpr",
                "fnr",
                "support",
                "degenerate_classifier",
            ],
            "properties": {
                "confusion_matrix": {
                    "type": "object",
                    "required": ["tp", "fp", "tn", "fn"],
                    "properties": {
                        "tp": {"type": "integer"},
                        "fp": {"type": "integer"},
                        "tn": {"type": "integer"},
                        "fn": {"type": "integer"},
                    },
                },
                "accuracy": {"type": "number"},
                "precision": {"type": "number"},
                "recall": {"type": "number"},
                "f1": {"type": "number"},
                "roc_auc": {"type": ["number", "null"]},
                "pr_auc": {"type": ["number", "null"]},
                "fpr": {"type": "number"},
                "fnr": {"type": "number"},
                "support": {
                    "type": "object",
                    "required": ["total", "positive", "negative"],
                    "properties": {
                        "total": {"type": "integer"},
                        "positive": {"type": "integer"},
                        "negative": {"type": "integer"},
                    },
                },
                "degenerate_classifier": {"type": "boolean"},
            },
        },
        "per_class": {"type": ["array", "null"]},
        "per_attack_category": {"type": ["array", "null"]},
        "baselines": {"type": ["array", "null"]},
        "bootstrap_ci": {"type": ["object", "null"]},
        "threshold": {"type": ["object", "null"]},
    },
}


def compute_file_sha256(path: Path | str) -> str:
    """Compute standard lowercase SHA-256 hex digest of a file in 64KB chunks."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Cannot hash non-existent file: {target}")
    hasher = hashlib.sha256()
    with open(target, "rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def get_git_info() -> dict[str, Any]:
    """Retrieve current repository commit, branch, describe string, and dirty status."""
    import subprocess

    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        commit = "unknown"

    try:
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        branch = "unknown"

    try:
        describe = subprocess.check_output(
            ["git", "describe", "--tags", "--always", "--dirty"], stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        describe = "unknown"

    try:
        status_out = subprocess.check_output(
            ["git", "status", "--porcelain"], stderr=subprocess.DEVNULL, text=True
        ).strip()
        worktree_dirty = bool(status_out)
    except Exception:
        worktree_dirty = True

    return {
        "commit": commit,
        "branch": branch,
        "describe": describe,
        "worktree_dirty": worktree_dirty,
    }


def get_library_versions() -> dict[str, str]:
    """Inspect environment for key ML / data library versions."""
    libs = ["numpy", "pandas", "scikit-learn", "tensorflow", "torch", "keras", "pyarrow"]
    versions: dict[str, str] = {}
    for lib in libs:
        try:
            versions[lib] = importlib.metadata.version(lib)
        except Exception:
            versions[lib] = "not installed"
    return versions


def build_artifact_metadata(
    *,
    dataset_name: str,
    dataset_sha256: str | None = None,
    checkpoint_path: str,
    checkpoint_sha256: str,
    config_path: str | None = None,
    config_sha256: str | None = None,
    script_path: str | None = None,
    script_sha256: str | None = None,
    seed: int = 42,
    split_manifest_hash: str | None = None,
) -> dict[str, Any]:
    """Build canonical metadata block reflecting repository and execution environment."""
    git_info = get_git_info()
    return {
        "dataset_name": dataset_name,
        "dataset_sha256": dataset_sha256,
        "checkpoint_path": checkpoint_path,
        "checkpoint_sha256": checkpoint_sha256,
        "config_path": config_path,
        "config_sha256": config_sha256,
        "script_path": script_path,
        "script_sha256": script_sha256,
        "repo_commit": git_info["commit"],
        "repo_branch": git_info["branch"],
        "repo_describe": git_info["describe"],
        "worktree_dirty": git_info["worktree_dirty"],
        "library_versions": get_library_versions(),
        "random_seed": seed,
        "split_manifest_hash": split_manifest_hash,
    }


def validate_artifact(artifact: dict[str, Any]) -> list[str]:
    """Validate artifact dictionary against Schema v3 and semantic domain rules."""
    errors: list[str] = []

    # 1. Structural JSON Schema validation
    try:
        import jsonschema

        validator = jsonschema.Draft202012Validator(ARTIFACT_SCHEMA_V3)
        for err in validator.iter_errors(artifact):
            errors.append(f"Schema error at {list(err.path)}: {err.message}")
    except ImportError:
        for req in ARTIFACT_SCHEMA_V3["required"]:
            if req not in artifact:
                errors.append(f"Missing required top-level property: {req}")

        # Check metadata required fields
        if "metadata" in artifact and isinstance(artifact["metadata"], dict):
            meta_req = ARTIFACT_SCHEMA_V3["properties"]["metadata"].get("required", [])
            for m_req in meta_req:
                if m_req not in artifact["metadata"]:
                    errors.append(f"Missing required metadata property: {m_req}")

        # Check metrics required fields
        if "metrics" in artifact and isinstance(artifact["metrics"], dict):
            metrics_req = ARTIFACT_SCHEMA_V3["properties"]["metrics"].get("required", [])
            for met_req in metrics_req:
                if met_req not in artifact["metrics"]:
                    errors.append(f"Missing required metrics property: {met_req}")

    # 2. Semantic validations
    status = artifact.get("artifact_status")
    metadata = artifact.get("metadata", {})
    if status == "authoritative" and metadata.get("worktree_dirty") is True:
        errors.append(
            "Semantic error: artifact_status cannot be 'authoritative' while worktree_dirty is True"
        )

    metrics = artifact.get("metrics", {})
    cm = metrics.get("confusion_matrix")
    if cm is not None and isinstance(cm, dict):
        expected_degenerate = is_degenerate_classifier(cm)
        recorded_degenerate = metrics.get("degenerate_classifier")
        if recorded_degenerate != expected_degenerate:
            errors.append(
                f"Semantic error: metrics.degenerate_classifier ({recorded_degenerate}) "
                f"does not match confusion matrix state ({expected_degenerate})"
            )

    return errors


def write_artifact(
    artifact: dict[str, Any],
    path: Path | str,
    *,
    authoritative: bool = False,
) -> Path:
    """Save evaluation artifact to disk, verifying schema and cleanliness.

    If authoritative=True is requested but the worktree is dirty, downgrades to 'draft'.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    git_info = get_git_info()
    if authoritative:
        if git_info.get("worktree_dirty"):
            logger.warning(
                "Worktree is dirty. Downgrading artifact status from 'authoritative' to 'draft'."
            )
            artifact["artifact_status"] = "draft"
        else:
            artifact["artifact_status"] = "authoritative"
    elif "artifact_status" not in artifact:
        artifact["artifact_status"] = "draft"

    if "generated_at_utc" not in artifact:
        artifact["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    if "artifact_schema_version" not in artifact:
        artifact["artifact_schema_version"] = 3

    errors = validate_artifact(artifact)
    if errors:
        raise ValueError(f"Artifact validation failed with {len(errors)} error(s):\n" + "\n".join(errors))

    with open(target, "w", encoding="utf-8") as fh:
        json.dump(artifact, fh, indent=2)

    return target
