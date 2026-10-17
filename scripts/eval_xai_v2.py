#!/usr/bin/env python3
"""SHAP/LIME explanation-quality evaluation on held-out benchmark samples (issue #136).

    python scripts/eval_xai_v2.py --mode all            # consistency + CNN/SHAP + LSTM/LIME + diagnosis + smoke
    python scripts/eval_xai_v2.py --mode cnn --per-stratum 4
    python scripts/eval_xai_v2.py --mode smoke          # synthetic training-mean fixture only

Inputs (never downloaded; the run stops if a file is missing):
    data/processed/cicids2017/test.parquet + scaler.pkl     CNN held-out samples
    data/processed/cicids2017/val.parquet                    SHAP background / masking baselines
    data/raw/_clean/nslkdd/KDDTest+.txt                      LSTM held-out windows
    data/raw/_clean/nslkdd/KDDTrain+.txt                     LIME background / masking baselines
    models/cnn/, models/lstm/                                checkpoints (hash-checked)

Outputs: results/xai/<run_id>/ -- run_config.json, summary.json,
cnn_shap_{authoritative,runtime}.json, lstm_lime_{authoritative,runtime}.json, shap_diagnosis.json, smoke_synthetic.json, *_per_sample.json, plots/*.png
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _require(path: Path) -> Path:
    if not path.exists():
        raise SystemExit(f"missing input {path} -- this runner does not download data or checkpoints")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--mode", choices=["all", "cnn", "lstm", "diagnose", "smoke"], default="all")
    parser.add_argument("--data-root", type=Path, default=ROOT / "data")
    parser.add_argument("--nslkdd-dir", type=Path, default=None,
                        help="directory holding KDDTrain+.txt / KDDTest+.txt (default <data-root>/raw/_clean/nslkdd)")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "xai")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--per-stratum", type=int, default=8)
    parser.add_argument("--stability-runs", type=int, default=5)
    parser.add_argument("--shap-nsamples", type=int, default=200)
    parser.add_argument("--lime-samples", type=int, default=1000)
    parser.add_argument("--lstm-rows", type=int, default=4000)
    parser.add_argument("--cicids-max-rows", type=int, default=None, help="subsample test rows before stratifying")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--expected-hashes", type=Path, default=ROOT / "fixtures" / "golden" / "xai_golden_samples.json",
                        help="pinned checkpoint / input-schema hashes; the run aborts on a mismatch")
    parser.add_argument("--allow-hash-mismatch", action="store_true",
                        help="record but do not abort on checkpoint/schema hash mismatches (results are then not comparable)")
    args = parser.parse_args()

    import numpy as np

    from src.xai import evaluation as ev

    config = ev.EvalConfig(
        seed=args.seed, per_stratum=args.per_stratum, stability_runs=args.stability_runs,
        shap_nsamples=args.shap_nsamples, lime_samples=args.lime_samples, lstm_rows=args.lstm_rows,
    )
    run_id = args.run_id or f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{args.mode}-{uuid.uuid4().hex[:6]}"
    run_dir = args.out / run_id
    plots = run_dir / "plots"

    def log(msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    run_config = {"run_id": run_id, "mode": args.mode, "config": config.to_dict(), "environment": ev.environment(), "inputs": {}}
    summary: dict = {"run_id": run_id, "targets": {
        "note": "targets are fixed in docs/xai_evaluation.md before running; observed values are reported separately",
        "shap_stability_mean_jaccard": 0.70, "lime_stability_mean_jaccard": 0.70,
        "deletion_gap": "> 0 (attribution order beats random)", "insertion_gap": "> 0",
    }, "observed": {}}
    started = time.perf_counter()
    expected = json.loads(_require(args.expected_hashes).read_text())
    run_config["hash_verification"] = []

    def verify(kind: str, key: str, observed: str) -> None:
        want = expected.get(kind, {}).get(key)
        want = want.get("schema_sha256") if isinstance(want, dict) else want
        ok = want is not None and want == observed
        run_config["hash_verification"].append({"kind": kind, "key": key, "expected": want, "observed": observed, "match": ok})
        if not ok and not args.allow_hash_mismatch:
            raise SystemExit(f"{kind} hash mismatch for {key}: expected {want}, got {observed} "
                             "(refusing to evaluate a different checkpoint/schema; see --allow-hash-mismatch)")
        log(f"verified {kind} {key}: {'ok' if ok else 'MISMATCH'}")

    cnn = lstm = None
    cnn_configs: dict = {}
    proc = args.data_root / "processed" / "cicids2017"
    if args.mode in ("all", "cnn", "diagnose", "smoke"):
        authoritative = json.loads((ROOT / "results" / "cnn" / "authoritative_result.json").read_text())
        wanted = ["authoritative", "runtime"] if args.mode in ("all", "cnn") else ["authoritative"]
        if args.mode == "smoke":
            wanted = ["runtime"]
        for name in wanted:
            det = ev.build_cnn_detector(_require(args.models_dir), name, _require(proc / "scaler.pkl") if name == "authoritative" else None)
            cnn_configs[name] = det
            verify("checkpoints", f"cnn/{det.checkpoint_filename}", det.checkpoint_sha256)
            if name == "runtime":
                verify("input_schemas", "cnn_runtime", ev.schema_info(det)["schema_sha256"])
            run_config["inputs"][f"cnn_{name}"] = {
                "checkpoint_file": det.checkpoint_filename,
                "checkpoint_sha256": det.checkpoint_sha256,
                "preprocessor": det.preprocessor_source,
                "authoritative_result_checkpoint_sha256": authoritative.get("checkpoint_sha256"),
                "matches_authoritative_result": det.checkpoint_sha256 == authoritative.get("checkpoint_sha256"),
                "threshold": ev.check_threshold_provenance(args.models_dir / "cnn", det.checkpoint_sha256),
                **ev.schema_info(det),
            }
        cnn = cnn_configs.get("authoritative") or cnn_configs.get("runtime")

    if args.mode in ("all", "cnn", "diagnose"):
        test = ev.load_cicids(_require(proc / "test.parquet"), _require(proc / "scaler.pkl"), cnn, max_rows=args.cicids_max_rows)
        background = ev.load_cicids(_require(proc / "val.parquet"), proc / "scaler.pkl", cnn, max_rows=20000)
        run_config["inputs"]["cicids_test"] = test["provenance"]
        run_config["inputs"]["cicids_background"] = {**background["provenance"], "split": "validation (not test)"}
        log(f"CICIDS test rows {test['provenance']['rows']}, background rows {background['provenance']['rows']}")

        if args.mode in ("all", "cnn"):
            for name, det in cnn_configs.items():
                per = args.per_stratum if name == "authoritative" else max(2, args.per_stratum // 2)
                cfg = ev.EvalConfig(**{**config.__dict__, "per_stratum": per})
                res = ev.evaluate_shap(det, test, background["raw"], cfg, log=log)
                ev.write_json(run_dir / f"cnn_shap_{name}.json", ev.strip_bulky(res))
                ev.write_json(run_dir / f"cnn_shap_{name}_per_sample.json", {"per_sample": res["per_sample"]})
                ev.plot_curves(res["mean_curves"], f"CNN / SHAP ({name}): mean deletion & insertion curves, held-out CICIDS2017",
                               plots / f"cnn_shap_{name}_curves.png")
                summary["observed"][f"cnn_shap_{name}"] = {
                    "checkpoint": res["checkpoint"],
                    "stability_mean_jaccard": res["stability"]["mean_jaccard"],
                    "faithfulness": {k: {"deletion_gap": v.get("mean_deletion_gap"), "insertion_gap": v.get("mean_insertion_gap"),
                                         "share_deletion_gap_positive": v.get("share_deletion_gap_positive")}
                                     for k, v in res["faithfulness"].items()},
                    "baseline_validity": res["baseline_validity"],
                    "failure_rate": res["failure_rate"], "runtime_s": res["runtime_seconds_per_explanation"],
                    "saturated_probability_share": res["saturated_probability_share"],
                    "samples_by_stratum": res["samples_by_stratum"],
                    "consistency_checks_passed": all(c["passed"] for c in res["consistency_checks"]),
                }
                log(f"CNN/SHAP {name}: stability {res['stability']['mean_jaccard']:.3f}")

        if args.mode in ("all", "diagnose"):
            diag = ev.diagnose_shap(cnn, test, background["raw"], config, log=log)
            diag["checkpoint"] = {"file": cnn.checkpoint_filename, "sha256": cnn.checkpoint_sha256}
            ev.write_json(run_dir / "shap_diagnosis.json", diag)
            ev.plot_bars({k: v["stability_mean_jaccard"] for k, v in diag["variants"].items()},
                         "SHAP stability by variant (mean pairwise Jaccard, top-10)", "Jaccard", plots / "shap_diagnosis_stability.png")
            ev.plot_bars({k: v["runtime_seconds_per_explanation"] for k, v in diag["variants"].items()},
                         "SHAP runtime by variant", "seconds / explanation", plots / "shap_diagnosis_runtime.png")
            summary["observed"]["shap_diagnosis"] = {k: v for k, v in diag.items() if k != "samples_by_stratum"}

    if args.mode in ("all", "lstm"):
        from src.detection.lstm_detector import LSTMDetector

        lstm_files = {"authoritative": "lstm_threat_model_retrained.keras", "runtime": "lstm_threat_model.keras"}
        nsl = args.nslkdd_dir or (args.data_root / "raw" / "_clean" / "nslkdd")
        for name, filename in lstm_files.items():
            lstm = LSTMDetector(model_dir=_require(args.models_dir / "lstm"), checkpoint_filename=filename)
            _require(args.models_dir / "lstm" / filename)
            lstm._ensure_loaded()
            verify("checkpoints", f"lstm/{filename}", lstm.checkpoint_sha256)
            verify("input_schemas", "lstm", ev.schema_info(lstm)["schema_sha256"])
            run_config["inputs"][f"lstm_{name}"] = {
                "checkpoint_file": filename,
                "checkpoint_sha256": lstm.checkpoint_sha256,
                "threshold": ev.check_threshold_provenance(args.models_dir / "lstm", lstm.checkpoint_sha256),
                **ev.schema_info(lstm),
            }
            # All of KDDTest+ is scored (cheap) so every stratum can be filled;
            # lstm_rows caps the KDDTrain+ background only.
            test_w = ev.load_nslkdd_windows(_require(nsl / "KDDTest+.txt"), lstm, max_rows=10**6)
            train_w = ev.load_nslkdd_windows(_require(nsl / "KDDTrain+.txt"), lstm, max_rows=config.lstm_rows)
            run_config["inputs"]["kdd_test"] = test_w["provenance"]
            run_config["inputs"]["kdd_background"] = {**train_w["provenance"], "split": "KDDTrain+ (not test)"}
            log(f"LSTM {name}: NSL-KDD test windows {len(test_w['windows'])}, background windows {len(train_w['windows'])}")
            per = args.per_stratum if name == "authoritative" else max(2, args.per_stratum // 2)
            cfg = ev.EvalConfig(**{**config.__dict__, "per_stratum": per})
            res = ev.evaluate_lime(lstm, test_w, train_w["windows"], cfg, log=log)
            res["checkpoint"] = {"file": filename, "sha256": lstm.checkpoint_sha256, "threshold": float(lstm._threshold)}
            ev.write_json(run_dir / f"lstm_lime_{name}.json", ev.strip_bulky(res))
            ev.write_json(run_dir / f"lstm_lime_{name}_per_sample.json", {"per_sample": res["per_sample"]})
            ev.plot_curves(res["mean_curves"], f"LSTM / LIME ({name}): mean deletion & insertion curves, held-out KDDTest+ windows",
                           plots / f"lstm_lime_{name}_curves.png")
            summary["observed"][f"lstm_lime_{name}"] = {
                "checkpoint": res["checkpoint"],
                "stability_base_features_mean_jaccard": res["stability"]["base_features"]["mean_jaccard"],
                "stability_cells_mean_jaccard": res["stability"]["cells"]["mean_jaccard"],
                "faithfulness": {k: {"deletion_gap": v.get("mean_deletion_gap"), "insertion_gap": v.get("mean_insertion_gap"),
                                     "share_deletion_gap_positive": v.get("share_deletion_gap_positive")}
                                 for k, v in res["faithfulness"].items()},
                "baseline_validity": res.get("baseline_validity"),
                "failure_rate": res["failure_rate"], "runtime_s": res["runtime_seconds_per_explanation"],
                "samples_by_stratum": res["samples_by_stratum"],
                "consistency_checks_passed": all(c["passed"] for c in res["consistency_checks"]),
            }
            log(f"LSTM/LIME {name}: stability {res['stability']['base_features']['mean_jaccard']:.3f}")
            if name == "authoritative" and args.mode == "all":
                # LIME sample-count sensitivity (stability vs cost), same metric definitions.
                sens = {}
                for n_lime in (500, 2000, 5000):
                    scfg = ev.EvalConfig(**{**config.__dict__, "per_stratum": 2, "stability_runs": 3, "lime_samples": n_lime,
                                            "n_random_orders": 3})
                    r = ev.evaluate_lime(lstm, test_w, train_w["windows"], scfg)
                    sens[f"n_lime_samples_{n_lime}"] = {
                        "stability_base_features_mean_jaccard": r["stability"]["base_features"]["mean_jaccard"],
                        "stability_cells_mean_jaccard": r["stability"]["cells"]["mean_jaccard"],
                        "runtime_seconds_per_explanation": r["runtime_seconds_per_explanation"]["mean"],
                        "deletion_gap_background": r["faithfulness"]["background"]["mean_deletion_gap"],
                    }
                    log(f"LIME sensitivity n={n_lime}: stability {sens[f'n_lime_samples_{n_lime}']['stability_base_features_mean_jaccard']:.3f}")
                ev.write_json(run_dir / "lime_sample_sensitivity.json", sens)
                ev.plot_bars({k: v["stability_base_features_mean_jaccard"] for k, v in sens.items()},
                             "LIME stability by sample count (mean pairwise Jaccard, top-5 base features)", "Jaccard",
                             plots / "lime_sensitivity_stability.png")
                summary["observed"]["lime_sample_sensitivity"] = sens

    if args.mode in ("all", "smoke"):
        # Synthetic training-mean flows: smoke fixture only, never primary evidence.
        from src.xai.eval_metrics import run_eval, synthetic_flows
        from src.xai.shap_explainer import CNNExplainer
        import tempfile

        cnn = cnn_configs.get("runtime") or cnn
        explainer = CNNExplainer(cnn, cache_dir=tempfile.mkdtemp())
        explainer.warm_up()
        smoke = run_eval(synthetic_flows(cnn._feature_columns, n=3, detector=cnn), cnn, explainer, stability_runs=3)
        smoke["role"] = "smoke fixture only (synthetic inputs centred on the training mean); not evaluation evidence"
        ev.write_json(run_dir / "smoke_synthetic.json", smoke)
        summary["observed"]["smoke_synthetic"] = {"mean_stability": smoke["mean_stability"],
                                                  "mean_faithfulness_delta": smoke["mean_faithfulness_delta"], "role": smoke["role"]}

    # Bootstrap CIs over explained samples (scripts/summarize_xai_run.py).
    import subprocess

    subprocess.run([sys.executable, str(ROOT / "scripts" / "summarize_xai_run.py"), str(run_dir)], check=False)

    run_config["runtime_seconds"] = time.perf_counter() - started
    ev.write_json(run_dir / "run_config.json", run_config)
    ev.write_json(run_dir / "summary.json", summary)
    log(f"wrote {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
