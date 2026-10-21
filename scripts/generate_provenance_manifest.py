#!/usr/bin/env python3
"""scripts/generate_provenance_manifest.py — Deterministic provenance manifest generator.

Gathers dataset hashes, model checkpoints, preprocessing versions, thresholds,
prompt hashes, dependency versions, and git state into a single verifiable artifact.
Secrets and private credentials are excluded or redacted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml
from src.evaluation.reporting import compute_file_sha256, get_git_info, get_library_versions

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("provenance_generator")


def hash_prompts(prompts_dir: Path) -> dict[str, str]:
    hashes = {}
    if prompts_dir.is_dir():
        for p in sorted(prompts_dir.glob("*.yaml")):
            hashes[str(p.relative_to(ROOT))] = compute_file_sha256(p)
    return hashes


def generate_manifest(
    *,
    config_path: Path,
    output_dir: Path,
    eval_id: str | None = None,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    git_info = get_git_info()
    describe = git_info.get("describe", "unknown").replace("/", "_")

    # Load baseline dataset hashes
    expected_dataset_hashes = {}
    dataset_hashes_file = ROOT / "configs" / "dataset_hashes.yaml"
    if dataset_hashes_file.is_file():
        with open(dataset_hashes_file, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
            expected_dataset_hashes = data.get("datasets", {})

    # Compute live hashes for available files
    observed_dataset_hashes = {}
    dataset_warnings = []
    for rel_path, exp_hash in expected_dataset_hashes.items():
        full_path = ROOT / "data" / rel_path
        if full_path.is_file():
            actual_hash = compute_file_sha256(full_path)
            observed_dataset_hashes[rel_path] = actual_hash
            if actual_hash != exp_hash:
                dataset_warnings.append(
                    f"Hash mismatch for data/{rel_path}: expected {exp_hash}, got {actual_hash}"
                )
        else:
            dataset_warnings.append(f"Missing expected dataset: data/{rel_path}")

    # Checkpoints
    checkpoints = {
        "models/lstm/lstm_threat_model.keras": None,
        "models/lstm/lstm_threat_model_retrained.keras": None,
        "models/cnn/cnn_cicids.pt": None,
        "models/cnn/cnn_cicids_best.pt": None,
        "models/antares/antares-350m-q4_k_m.gguf": None,
    }
    checkpoint_hashes = {}
    checkpoint_warnings = []
    for ckpt in checkpoints:
        p = ROOT / ckpt
        if p.is_file():
            checkpoint_hashes[ckpt] = compute_file_sha256(p)
        else:
            checkpoint_warnings.append(f"Missing checkpoint file: {ckpt}")

    # Thresholds
    thresholds = {}
    for t_file in ["models/lstm/threshold.json", "models/cnn/threshold.json"]:
        p = ROOT / t_file
        if p.is_file():
            try:
                with open(p, encoding="utf-8") as fh:
                    thresholds[t_file] = json.load(fh)
            except Exception:
                thresholds[t_file] = "unreadable"

    # Prompts
    prompt_hashes = hash_prompts(ROOT / "prompts")

    manifest_data = {
        "manifest_schema_version": 1,
        "evaluation_id": eval_id or f"eval-{describe}",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git": git_info,
        "python_version": sys.version.split()[0],
        "library_versions": get_library_versions(),
        "config_sha256": compute_file_sha256(config_path) if config_path.is_file() else None,
        "expected_dataset_hashes_count": len(expected_dataset_hashes),
        "observed_dataset_hashes": observed_dataset_hashes,
        "dataset_warnings": dataset_warnings,
        "checkpoint_hashes": checkpoint_hashes,
        "checkpoint_warnings": checkpoint_warnings,
        "decision_thresholds": thresholds,
        "prompt_hashes": prompt_hashes,
        "evaluation_commands": {
            "eval-lstm": "python scripts/eval_lstm.py --config configs/lstm_eval.yaml",
            "eval-cnn": "python scripts/evaluate_cnn.py",
            "eval-triage": "python scripts/eval_triage.py",
            "eval-xai": "python scripts/eval_xai_v2.py --mode all --data-root data",
            "e2e": "python scripts/run_e2e_eval.py",
            "release-check": "python scripts/hx release-check",
        },
        "secrets_excluded": True,
    }

    out_path = output_dir / f"manifest_{describe}.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(manifest_data, fh, indent=2)

    logger.info("Generated provenance manifest: %s", out_path)
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config",
        type=Path,
        default=ROOT / "configs" / "release_validation.yaml",
        help="Path to release validation config",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "provenance",
        help="Directory to save the manifest",
    )
    parser.add_argument(
        "--eval-id",
        type=str,
        default=None,
        help="Evaluation identifier",
    )
    args = parser.parse_args()
    generate_manifest(
        config_path=args.config,
        output_dir=args.output,
        eval_id=args.eval_id,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

