"""20-alert triage evaluation — precision & recall against synthetic labels.

IMPORTANT:
    This script requires a running Ollama instance with the configured
    model.  It makes REAL LLM API calls and is NOT part of the unit test
    suite.

    The labels in ``fixtures/datasets/triage_eval_20.json`` are SYNTHETIC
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

import json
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

FIXTURE_PATH = ROOT / "fixtures" / "datasets" / "triage_eval_20.json"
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
    assert len(entries) == 20, f"Expected 20 alerts, got {len(entries)}"

    llm_client = LLMClient(host=ollama_host, timeout=120.0, max_retries=2)
    triager = AlertTriager(llm_client=llm_client, model=model)

    tp = fp = fn = tn = 0
    errors: list[str] = []
    records: list[dict] = []

    for i, entry in enumerate(entries, 1):
        alert = _parse_alert(entry["alert"])
        context = _build_context_from_fixture(alert, entry.get("related_alerts", []))
        log_entries = entry.get("log_entries", [])
        ground_truth = entry["ground_truth_verdict"]
        gt_positive = ground_truth == "escalate"

        print(f"[{i:2d}/20] {alert.id:<12s} gt={ground_truth:<20s}", end="", flush=True)

        try:
            result = triager.triage(alert, context, log_entries or None)
            predicted = result.verdict.value
            pred_positive = result.verdict == POSITIVE_CLASS
        except (TriageError, LLMClientError) as exc:
            predicted = f"ERROR: {exc}"
            pred_positive = False
            errors.append(f"{alert.id}: {exc}")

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

        records.append(
            {
                "alert_id": alert.id,
                "ground_truth": ground_truth,
                "predicted": predicted,
                "outcome": tag,
            }
        )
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

    print(f"\nPrecision: {precision:.2%}")
    print(f"Recall:    {recall:.2%}")

    if errors:
        print(f"\nErrors ({len(errors)}):")
        for e in errors:
            print(f"  - {e}")

    print(
        "\nNOTE: These metrics are computed against SYNTHETIC test labels "
        "and represent a baseline/demo of the evaluation pipeline, "
        "NOT production model accuracy."
    )

    # --- record results to disk (previously this script only printed) ------ #
    results_dir = ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    accuracy = (tp + tn) / len(entries) if entries else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "ollama_host": ollama_host,
        "dataset": str(FIXTURE_PATH.relative_to(ROOT)),
        "n": len(entries),
        "label_note": "SYNTHETIC hand-labelled alerts — baseline/demo, not production ground truth",
        "positive_class": POSITIVE_CLASS.value,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "metrics": {"precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy},
        "errors": errors,
        "records": records,
    }

    json_path = results_dir / "triage_eval.json"
    json_path.write_text(json.dumps(summary, indent=2))

    md_path = results_dir / "triage_eval.md"
    md_lines = [
        "# LLM triage evaluation (phi4-mini)",
        "",
        f"- Generated: {summary['generated_at']}",
        f"- Model: `{model}`",
        f"- Dataset: `{summary['dataset']}` ({len(entries)} alerts)",
        "- Labels: **synthetic hand-labelled** — baseline/demo, not production ground truth.",
        f"- Positive class: `{POSITIVE_CLASS.value}`",
        "",
        "## Metrics",
        "",
        "| metric | value |",
        "| --- | --- |",
        f"| precision | {precision:.2%} |",
        f"| recall | {recall:.2%} |",
        f"| f1 | {f1:.2%} |",
        f"| accuracy | {accuracy:.2%} |",
        "",
        f"Confusion: TP={tp} FP={fp} FN={fn} TN={tn}. Errors: {len(errors)}.",
        "",
        "## Per-alert outcomes",
        "",
        "| alert | ground truth | predicted | outcome |",
        "| --- | --- | --- | --- |",
    ]
    for rec in records:
        md_lines.append(
            f"| {rec['alert_id']} | {rec['ground_truth']} | {rec['predicted']} | {rec['outcome']} |"
        )
    md_path.write_text("\n".join(md_lines) + "\n")

    print(f"\nWrote {json_path.relative_to(ROOT)} and {md_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
