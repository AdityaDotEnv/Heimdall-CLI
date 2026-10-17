#!/usr/bin/env python3
"""Build (or verify) triage benchmark v2 and its manifest (issue #135).

    python scripts/build_triage_benchmark.py            # build; refuses to change a frozen held-out split
    python scripts/build_triage_benchmark.py --check    # exit 1 if files differ from a fresh build
    python scripts/build_triage_benchmark.py --unfreeze # deliberately create a NEW held-out split
    python scripts/build_triage_benchmark.py --kappa labels_secondary.json
        # labels_secondary.json: {"labeler": "name", "labels": {"<case_id>": "<label>", ...}}
        # records the second labeler and Cohen's kappa in the manifest
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.evaluation.triage.benchmark import (  # noqa: E402
    DEFAULT_SEED,
    FrozenBenchmarkError,
    build_benchmark,
    canonical_bytes,
    sha256_bytes,
    write_benchmark,
)
from src.evaluation.triage.playbook import cohens_kappa  # noqa: E402

DEFAULT_DIR = ROOT / "fixtures" / "datasets" / "triage_benchmark_v2"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--unfreeze", action="store_true")
    parser.add_argument("--kappa", type=Path, help="secondary labels JSON for inter-rater agreement")
    args = parser.parse_args()

    if args.check:
        splits = build_benchmark(args.seed)
        for split, cases in splits.items():
            fresh = canonical_bytes({"benchmark_version": json.loads((args.out / f"{split}.json").read_text())["benchmark_version"],
                                     "split": split, "cases": cases})
            if sha256_bytes(fresh) != sha256_bytes((args.out / f"{split}.json").read_bytes()):
                print(f"{split}.json differs from a fresh build")
                return 1
        print("benchmark files match a fresh build")
        return 0

    if args.kappa:
        manifest_path = args.out / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        secondary = json.loads(args.kappa.read_text())
        primary = {s["case_id"]: s["label"] for s in manifest["scenarios"]}
        shared = sorted(set(primary) & set(secondary["labels"]))
        if not shared:
            print("no overlapping case ids")
            return 1
        kappa = cohens_kappa([primary[c] for c in shared], [secondary["labels"][c] for c in shared])
        manifest["independent_labeling"] = {
            "second_labeler": secondary.get("labeler"),
            "cases_double_labeled": len(shared),
            "cohens_kappa": kappa,
            "limitation": None,
        }
        manifest_path.write_bytes(canonical_bytes(manifest))
        print(f"Cohen's kappa over {len(shared)} cases: {kappa:.3f}")
        return 0

    try:
        manifest = write_benchmark(args.out, args.seed, unfreeze=args.unfreeze)
    except FrozenBenchmarkError as exc:
        print(f"refusing: {exc}")
        return 2
    for name, info in manifest["files"].items():
        print(f"{name}: {info['cases']} cases sha256={info['sha256']}")
    print("label counts:", json.dumps(manifest["label_counts"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
