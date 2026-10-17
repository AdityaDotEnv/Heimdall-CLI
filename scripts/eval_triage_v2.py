#!/usr/bin/env python3
"""Evaluate a triage system on benchmark v2 (issue #135).

Baselines (offline, no model):
    python scripts/eval_triage_v2.py --system rule --split dev
    python scripts/eval_triage_v2.py --system all-baselines --split heldout

LLM (needs a reachable Ollama with the model pulled; never part of unit tests):
    python scripts/eval_triage_v2.py --system llm --split dev --model phi4-mini --temperature 0
    python scripts/eval_triage_v2.py --system llm --split heldout --model phi4-mini --temperature 0 --confirm-heldout

Run development experiments on --split dev only. Evaluate the frozen held-out
split once per final configuration, with --confirm-heldout.
Outputs land in results/triage_v2/<run_id>/ (run_config.json, predictions.jsonl, metrics.json).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.evaluation.triage.runner import DEFAULT_BENCH_DIR, DEFAULT_OUT_DIR, evaluate  # noqa: E402


def _short(metrics: dict) -> str:
    def fmt(v):
        return "n/a" if v is None else f"{v:.3f}"

    b = metrics["binary"]
    return (
        f"acc={fmt(metrics['accuracy'])} macroF1={fmt(metrics['macro_f1'])} "
        f"esc_recall={fmt(b['recall'])} FPR={fmt(b['fpr'])} unsafe_benign={fmt(metrics['unsafe_benign_rate'])}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--system", choices=["majority", "rule", "ml", "llm", "all-baselines"], required=True)
    parser.add_argument("--split", choices=["dev", "heldout"], required=True)
    parser.add_argument("--bench-dir", type=Path, default=DEFAULT_BENCH_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--model", default=os.environ.get("LLM_PRIMARY_MODEL", "phi4-mini"))
    parser.add_argument("--host", default=os.environ.get("OLLAMA_HOST", "http://localhost:11434"))
    parser.add_argument("--prompt-version", default="latest")
    parser.add_argument("--prompts-dir", type=Path, default=None, help="alternate prompts/ directory (dev experiments)")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--max-cases", type=int, default=None)
    parser.add_argument("--confirm-heldout", action="store_true")
    args = parser.parse_args()

    systems = ["majority", "rule", "ml"] if args.system == "all-baselines" else [args.system]
    if "llm" in systems and args.split == "heldout" and not args.confirm_heldout:
        print("held-out LLM evaluation must be deliberate: re-run with --confirm-heldout")
        return 2

    for system in systems:
        triager = None
        options = None
        if system == "llm":
            from src.reasoning.llm_client import LLMClient
            from src.reasoning.triage import AlertTriager

            options = {"temperature": args.temperature, "seed": args.seed}
            triager = AlertTriager(
                LLMClient(host=args.host, timeout=args.timeout, max_retries=1),
                model=args.model,
                generation_options=options,
            )
        result = evaluate(
            system=system, split=args.split, bench_dir=args.bench_dir, out_dir=args.out, seed=args.seed,
            triager=triager, model=args.model if system == "llm" else None,
            host=args.host if system == "llm" else None, prompt_version=args.prompt_version,
            options=options, prompts_dir=args.prompts_dir, max_cases=args.max_cases,
        )
        print(f"{system:9s} {args.split:8s} {_short(result['metrics'])}  -> {result['config'].get('run_dir')}")
        if system == "llm":
            print("  raw LLM verdicts:", _short(result["metrics"]["llm_raw"]))
            print("  schema-valid rate:", result["metrics"]["schema_valid_rate"],
                  "IOC grounding:", json.dumps(result["metrics"]["ioc_grounding"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
