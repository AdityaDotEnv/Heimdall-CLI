#!/usr/bin/env python3
"""Bootstrap confidence intervals for an XAI evaluation run (issue #136).

Reads the ``*_per_sample.json`` files written by ``scripts/eval_xai_v2.py``
and writes ``confidence_intervals.json`` next to them: for each explainer
configuration, the mean and 95 % percentile-bootstrap CI (resampling
explained samples) of stability and of every deletion/insertion gap.
The metric definitions are unchanged; this only quantifies how much the
reported means depend on which held-out samples were drawn.

    python scripts/summarize_xai_run.py results/xai/20261017-issue136
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np


def bootstrap(values: list[float], *, n_boot: int = 10_000, seed: int = 0) -> dict[str, float | int | None]:
    arr = np.asarray([v for v in values if v is not None], dtype=np.float64)
    if arr.size == 0:
        return {"n": 0, "mean": None, "ci95": None}
    rng = np.random.default_rng(seed)
    means = arr[rng.integers(0, arr.size, size=(n_boot, arr.size))].mean(axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    return {"n": int(arr.size), "mean": float(arr.mean()), "ci95": [float(lo), float(hi)]}


def summarize(per_sample: list[dict]) -> dict:
    ok = [s for s in per_sample if s.get("status") == "ok"]
    out: dict = {"explained": len(per_sample), "ok": len(ok)}
    for key in ("stability", "stability_base_features", "stability_cells"):
        if ok and key in ok[0]:
            out[key] = bootstrap([s[key]["mean_jaccard"] for s in ok])
    curves = sorted(ok[0]["curves"]) if ok else []
    out["faithfulness"] = {
        c: {gap: bootstrap([s["curves"][c][gap] for s in ok]) for gap in ("deletion_gap", "insertion_gap")}
        for c in curves
    }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    result = {"method": "percentile bootstrap over explained samples, 10,000 resamples, seed 0"}
    for path in sorted(args.run_dir.glob("*_per_sample.json")):
        name = path.name.removesuffix("_per_sample.json")
        result[name] = summarize(json.loads(path.read_text())["per_sample"])
    out = args.run_dir / "confidence_intervals.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
