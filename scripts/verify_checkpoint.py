"""scripts/verify_checkpoint.py — Inspect and verify model checkpoint file locally."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.evaluation.reporting import compute_file_sha256


def inspect_checkpoint(path: Path) -> dict[str, any]:
    if not path.is_file():
        raise FileNotFoundError(f"Checkpoint not found: {path}")

    size_bytes = path.stat().st_size
    sha256 = compute_file_sha256(path)

    # Check if LFS pointer
    with open(path, "rb") as fh:
        header = fh.read(200)
    is_pointer = header.startswith(b"version https://git-lfs.github.com/spec/v1")

    info = {
        "path": str(path),
        "size_bytes": size_bytes,
        "sha256": sha256,
        "is_lfs_pointer": is_pointer,
    }

    # Inspect zip / keras archive structure if binary
    if not is_pointer and path.suffix in [".keras", ".pt"]:
        try:
            import zipfile

            with zipfile.ZipFile(path, "r") as zf:
                info["archive_members"] = zf.namelist()
        except Exception:
            pass

    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path, help="Path to checkpoint (.keras or .pt)")
    args = parser.parse_args()

    info = inspect_checkpoint(args.checkpoint)
    print("Checkpoint Verification:")
    print(f"  Path:            {info['path']}")
    print(f"  Size:            {info['size_bytes']:,} bytes")
    print(f"  SHA-256:         {info['sha256']}")
    print(f"  LFS Pointer:     {info['is_lfs_pointer']}")
    if "archive_members" in info:
        print(f"  Archive Content: {info['archive_members']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

