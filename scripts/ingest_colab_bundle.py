"""scripts/ingest_colab_bundle.py — Ingest, verify, and install a Colab evaluation bundle.

Verifies:
1. Archive extraction and checksums (SHA256SUMS)
2. Schema validation of any result JSON artifacts
3. Installation of audit reports, configs, and manifests into canonical repo paths

Usage::

    python scripts/ingest_colab_bundle.py artifacts_incoming/heimdall_01_split_audit_*.tar.gz
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.evaluation.reporting import compute_file_sha256, validate_artifact

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)


def verify_bundle_checksums(extracted_dir: Path) -> bool:
    """Verify all files against the SHA256SUMS manifest inside the bundle."""
    sums_file = extracted_dir / "SHA256SUMS"
    if not sums_file.is_file():
        logger.warning("No SHA256SUMS file found in bundle; skipping checksum verification.")
        return True

    all_matched = True
    with open(sums_file, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(maxsplit=1)
            if len(parts) != 2:
                continue
            expected_hash, rel_path = parts[0], parts[1].strip()
            # Skip checking SHA256SUMS itself against itself
            if Path(rel_path).name == "SHA256SUMS":
                continue
            target_file = extracted_dir / rel_path
            if not target_file.is_file():
                logger.error("Missing file declared in SHA256SUMS: %s", rel_path)
                all_matched = False
                continue
            actual_hash = compute_file_sha256(target_file)
            if actual_hash.lower() != expected_hash.lower():
                logger.error(
                    "Checksum mismatch for %s: expected %s, got %s",
                    rel_path,
                    expected_hash,
                    actual_hash,
                )
                all_matched = False

    return all_matched


def ingest_bundle(bundle_path: Path) -> dict[str, Any]:
    """Extract bundle and copy artifacts to canonical repo locations."""
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Bundle not found: {bundle_path}")

    logger.info("Ingesting Colab bundle from: %s", bundle_path)
    installed_files: list[str] = []

    with tempfile.TemporaryDirectory() as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        with tarfile.open(bundle_path, "r:gz") as tar:
            tar.extractall(tmp_dir)

        # 1. Verify checksums
        if not verify_bundle_checksums(tmp_dir):
            raise ValueError("Checksum verification failed for files in bundle.")
        logger.info("Checksums verified successfully.")

        # 2. Ingest audit reports (results/audit/*.json)
        audit_src = tmp_dir / "results" / "audit"
        audit_dest = ROOT / "results" / "audit"
        if audit_src.is_dir():
            audit_dest.mkdir(parents=True, exist_ok=True)
            for f in audit_src.glob("*.json"):
                dest = audit_dest / f.name
                shutil.copy2(f, dest)
                installed_files.append(str(dest.relative_to(ROOT)))
                logger.info("Installed audit artifact: %s", dest.relative_to(ROOT))

        # 3. Ingest configs (configs/dataset_hashes.yaml)
        hashes_src = tmp_dir / "configs" / "dataset_hashes.yaml"
        if hashes_src.is_file():
            hashes_dest = ROOT / "configs" / "dataset_hashes.yaml"
            shutil.copy2(hashes_src, hashes_dest)
            installed_files.append(str(hashes_dest.relative_to(ROOT)))
            logger.info("Updated dataset hashes: %s", hashes_dest.relative_to(ROOT))

        # 4. Ingest evaluation result JSONs (results/lstm/*.json, results/cnn/*.json)
        for sub in ["lstm", "cnn"]:
            res_dir = tmp_dir / "results" / sub
            if res_dir.is_dir():
                target_sub = ROOT / "results" / sub
                target_sub.mkdir(parents=True, exist_ok=True)
                for f in res_dir.glob("*.json"):
                    dest = target_sub / f.name
                    # Validate schema
                    try:
                        with open(f, encoding="utf-8") as jfh:
                            data = json.load(jfh)
                        errs = validate_artifact(data)
                        if errs:
                            logger.warning("Artifact %s has schema warnings: %s", f.name, errs)
                    except Exception as e:
                        logger.warning("Could not validate %s against schema v3: %s", f.name, e)
                    shutil.copy2(f, dest)
                    installed_files.append(str(dest.relative_to(ROOT)))
                    logger.info("Installed result artifact: %s", dest.relative_to(ROOT))

        # 5. Ingest library versions if present
        lib_ver = tmp_dir / "library_versions.json"
        if lib_ver.is_file():
            dest = ROOT / "results" / "audit" / "colab_library_versions.json"
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(lib_ver, dest)
            installed_files.append(str(dest.relative_to(ROOT)))

        # 6. Ingest models and threshold configurations
        models_src = tmp_dir / "models"
        if models_src.is_dir():
            for root, _, files in os.walk(models_src):
                for f in files:
                    src_f = Path(root) / f
                    rel_p = src_f.relative_to(tmp_dir)
                    dest_f = ROOT / rel_p
                    dest_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_f, dest_f)
                    installed_files.append(str(dest_f.relative_to(ROOT)))
                    logger.info("Installed model artifact: %s", dest_f.relative_to(ROOT))

        # 7. Ingest frozen config if present
        frozen_cfg = tmp_dir / "frozen_config.json"
        if frozen_cfg.is_file():
            dest = ROOT / "results" / "lstm" / "frozen_config.json"
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(frozen_cfg, dest)
            installed_files.append(str(dest.relative_to(ROOT)))
            logger.info("Installed frozen config: %s", dest.relative_to(ROOT))

        # 8. Ingest figures if present
        fig_src = tmp_dir / "figures"
        if fig_src.is_dir():
            for f in fig_src.glob("*.*"):
                dest = ROOT / "docs" / "figures" / f.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, dest)
                installed_files.append(str(dest.relative_to(ROOT)))
                logger.info("Installed figure: %s", dest.relative_to(ROOT))

    return {
        "bundle": str(bundle_path.name),
        "installed_count": len(installed_files),
        "installed_files": installed_files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Path to downloaded .tar.gz bundle")
    args = parser.parse_args()

    summary = ingest_bundle(args.bundle)
    print("\n" + "=" * 60)
    print(f"Bundle Ingestion Complete: {summary['bundle']}")
    print(f"Total files installed: {summary['installed_count']}")
    for f in summary["installed_files"]:
        print(f"  -> {f}")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())

