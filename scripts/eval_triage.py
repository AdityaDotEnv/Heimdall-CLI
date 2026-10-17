"""20-alert triage evaluation — precision & recall against synthetic labels.

IMPORTANT:
    This script requires a running Ollama instance with the configured
    model.  It makes REAL LLM API calls and is NOT part of the unit test
    suite.

    DEPRECATED AS EVIDENCE (issue #135): the v1 fixture maps four rule IDs
    one-to-one onto the four labels, so a rule-ID lookup scores 100% and
    this script cannot measure triage quality. Use benchmark v2 instead:
    ``scripts/eval_triage_v2.py`` (see docs/triage_evaluation.md).

    The labels in ``fixtures/datasets/triage_eval_100.json`` are SYNTHETIC
    test labels.  Precision/recall numbers from this script are a
    baseline/demo of the evaluation pipeline, NOT production model
    accuracy.  Do not present them as such.

Evaluation definition:
    Positive class:  ``escalate``
    Negative classes: ``monitor``, ``benign``, ``insufficient_data``
    Question: "Does the model correctly identify alerts that require
    escalation?"

Usage (Windows PowerShell):
    $env:OLLAMA_HOST = "http://localhost:11434"   # default
    $env:LLM_PRIMARY_MODEL = "phi4-mini"          # default
    python scripts/eval_triage.py

Usage (Linux/macOS):
    OLLAMA_HOST=http://localhost:11434 LLM_PRIMARY_MODEL=phi4-mini \\
        python scripts/eval_triage.py
"""

from __future__ import annotations

import hashlib
import json
import time
from sklearn.metrics import roc_auc_score, f1_score
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Ensure the repo root is importable.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.models import Alert, Severity
from src.models.triage_result import TriageVerdict
from src.reasoning.context_window import CorrelationContext, RelatedAlert
from src.reasoning.llm_client import LLMClient, LLMClientError
from src.reasoning.triage import AlertTriager, TriageError

FIXTURE_PATH = ROOT / "fixtures" / "datasets" / "triage_eval_100.json"
POSITIVE_CLASS = TriageVerdict.ESCALATE


def _severity_from_str(s: str) -> Severity:
    return Severity(s.lower())


def _parse_alert(data: dict) -> Alert:
    """Parse an alert dict from the evaluation fixture."""
    d = dict(data)
    d["severity"] = _severity_from_str(d["severity"])
    if "ts" in d and isinstance(d["ts"], str):
        d["ts"] = datetime.fromisoformat(d["ts"].replace("Z", "+00:00"))
    return Alert.model_validate(d)


def _build_context_from_fixture(
    alert: Alert, related_dicts: list[dict]
) -> CorrelationContext:
    """Build a CorrelationContext from the fixture's related_alerts list."""
    related: list[RelatedAlert] = []
    for rd in related_dicts:
        ra = _parse_alert(rd)
        matched_on: list[str] = []
        if alert.source_ip and ra.source_ip == alert.source_ip:
            matched_on.append("source_ip")
        if alert.user and ra.user == alert.user:
            matched_on.append("user")
        host = alert.agent_id or alert.agent_name
        if host and host in (ra.agent_id, ra.agent_name):
            matched_on.append("host")
        related.append(RelatedAlert(alert=ra, matched_on=matched_on))

    summary_lines: list[str] = []
    for ra in related:
        a = ra.alert
        bits = [f"[{a.ts.isoformat()}]", f"severity={a.severity.value}"]
        if a.rule_description:
            bits.append(a.rule_description)
        if a.source_ip:
            bits.append(f"src_ip={a.source_ip}")
        if a.user:
            bits.append(f"user={a.user}")
        bits.append(f"(id={a.id})")
        summary_lines.append(" ".join(bits))

    return CorrelationContext(
        alert_id=alert.id,
        related_alerts=related,
        summary_text="\n".join(summary_lines),
        token_estimate=0,
        truncated=False,
    )


def main() -> None:
    ollama_host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    model = os.environ.get("LLM_PRIMARY_MODEL", "phi4-mini")

    print(f"Ollama host: {ollama_host}")
    print(f"Model:       {model}")
    print(f"Fixture:     {FIXTURE_PATH}")
    print()

    with open(FIXTURE_PATH, encoding="utf-8") as f:
        dataset = json.load(f)

    entries = dataset["alerts"]
    assert len(entries) >= 100, f"Expected >=100 alerts, got {len(entries)}"

    llm_client = LLMClient(host=ollama_host, timeout=120.0, max_retries=2)
    triager = AlertTriager(llm_client=llm_client, model=model)

    tp = fp = fn = tn = 0
    errors: list[str] = []
    
    y_true = []
    y_pred_binary = []
    y_scores = []
    latencies = []

    for i, entry in enumerate(entries, 1):
        alert = _parse_alert(entry["alert"])
        context = _build_context_from_fixture(alert, entry.get("related_alerts", []))
        log_entries = entry.get("log_entries", [])
        ground_truth = entry["ground_truth_verdict"]
        gt_positive = ground_truth == "escalate"

        print(f"[{i:3d}/{len(entries)}] {alert.id:<12s} gt={ground_truth:<20s}", end="", flush=True)

        try:
            t0 = time.time()
            result = triager.triage(alert, context, log_entries or None)
            lat = time.time() - t0
            latencies.append(lat)
            
            predicted = result.verdict.value
            pred_positive = result.verdict == POSITIVE_CLASS
            
            # Confidence for escalate
            prob = result.confidence if pred_positive else (1.0 - result.confidence)
            
        except (TriageError, LLMClientError) as exc:
            predicted = f"ERROR: {exc}"
            pred_positive = False
            prob = 0.0
            errors.append(f"{alert.id}: {exc}")

        y_true.append(1 if gt_positive else 0)
        y_pred_binary.append(1 if pred_positive else 0)
        y_scores.append(prob)

        if gt_positive and pred_positive:
            tp += 1
            tag = "TP"
        elif not gt_positive and pred_positive:
            fp += 1
            tag = "FP"
        elif gt_positive and not pred_positive:
            fn += 1
            tag = "FN"
        else:
            tn += 1
            tag = "TN"

        print(f"  pred={predicted:<20s}  [{tag}]")

    print("\n" + "=" * 60)
    print("RESULTS (synthetic labels — baseline/demo only)")
    print("=" * 60)
    print(f"True Positives:  {tp}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print(f"True Negatives:  {tn}")

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    try:
        auc = roc_auc_score(y_true, y_scores)
    except ValueError:
        auc = 0.0
    f1 = f1_score(y_true, y_pred_binary)
    avg_lat = sum(latencies)/len(latencies) if latencies else 0.0

    print(f"\nPrecision: {precision:.2%}")
    print(f"Recall:    {recall:.2%}")
    print(f"F1 Score:  {f1:.2%}")
    print(f"AUC-ROC:   {auc:.4f}")
    print(f"Avg Latency: {avg_lat:.2f}s")
    
    # False positive / negative rates are what the release claims are phrased
    # in, so they are recorded rather than left to be derived by the reader.
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    ordered_latencies = sorted(latencies)
    percentile = lambda q: (
        float(ordered_latencies[min(int(q * len(ordered_latencies)), len(ordered_latencies) - 1)])
        if ordered_latencies
        else 0.0
    )

    print(f"FPR:       {fpr:.2%}")
    print(f"FNR:       {fnr:.2%}")

    # Save baseline. The artifact carries its own provenance so a number read
    # from it can be traced back to a fixture, a model and a run (issue #107).
    out_file = ROOT / "results" / "triage_eval_baseline.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    fixture_digest = hashlib.sha256(Path(FIXTURE_PATH).read_bytes()).hexdigest()
    with open(out_file, "w") as out:
        import json as jsn
        jsn.dump({
            "schema_version": 2,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "claim_scope": "synthetic_label_baseline",
            "claim_statement": (
                "Baseline against SYNTHETIC triage labels. This is a demonstration of the "
                "evaluation pipeline, NOT production triage accuracy, and must not be cited "
                "as a measured detection or escalation quality claim."
            ),
            "model": model,
            "provenance": {
                "fixture_path": str(Path(FIXTURE_PATH).relative_to(ROOT)),
                "fixture_sha256": fixture_digest,
                "evaluation_script": "scripts/eval_triage.py",
                "ollama_host": ollama_host,
                "label_provenance": "synthetic; constructed test labels, not verified ground truth",
                "positive_class": POSITIVE_CLASS.value,
                "example_count": len(entries),
                "error_count": len(errors),
            },
            "metrics": {
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "false_positive_rate": fpr,
                "false_negative_rate": fnr,
                "auc_roc": auc,
                "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
                "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            },
            "latency": {
                "avg_latency_s": avg_lat,
                "p50_latency_s": percentile(0.50),
                "p95_latency_s": percentile(0.95),
                "min_latency_s": float(ordered_latencies[0]) if ordered_latencies else 0.0,
                "max_latency_s": float(ordered_latencies[-1]) if ordered_latencies else 0.0,
                "measured_calls": len(latencies),
                "measurement_note": (
                    "Wall-clock per triage call against a local Ollama instance; depends on host "
                    "load and model, and is not a service-level guarantee."
                ),
            },
        }, out, indent=2)
    print(f"Saved baseline metrics to {out_file}")

    if errors:
        print(f"\nErrors ({len(errors)}):")
        for e in errors:
            print(f"  - {e}")

    print(
        "\nNOTE: These metrics are computed against SYNTHETIC test labels "
        "and represent a baseline/demo of the evaluation pipeline, "
        "NOT production model accuracy."
    )


if __name__ == "__main__":
    main()
