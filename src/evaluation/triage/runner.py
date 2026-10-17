"""Evaluation runner for triage benchmark v2 (issue #135).

Runs one *system* over one *split* and writes machine-readable artefacts::

    <out_dir>/<run_id>/
        run_config.json     backend, model id/digest, prompt id/version/hash, options,
                            seed, git commit, library versions, benchmark hashes, runtime
        predictions.jsonl   one record per case (prediction, schema validity, IOC counts,
                            latency, failure kind, fail-safe decision)
        metrics.json        :func:`.metrics.summarize` output

Systems
-------
``majority`` / ``rule`` / ``ml``  baselines -- offline, no model needed.
``llm``                            AlertTriager against a local Ollama model. Reports both the
                                   raw LLM verdict and the LLM-assisted decision (fail-safe
                                   :func:`src.reasoning.decision_policy.resolve_triage`, which
                                   also uses the case's ML result when present).

Rules
-----
* The held-out split is verified against the frozen hash before running.
* ``--split heldout`` with ``--system llm`` requires ``--confirm-heldout`` so held-out
  runs are deliberate, separate from development iterations.
* Nothing here fabricates results: an LLM failure is recorded as a failure (and the
  fail-safe verdict ``insufficient_data``), never as a correct or benign answer.
"""

from __future__ import annotations

import contextlib
import json
import platform
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import baselines
from .benchmark import BENCHMARK_VERSION, load_split, sha256_bytes
from .metrics import summarize

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BENCH_DIR = ROOT / "fixtures" / "datasets" / "triage_benchmark_v2"
DEFAULT_OUT_DIR = ROOT / "results" / "triage_v2"
SYSTEMS = ("majority", "rule", "ml", "llm")


# --------------------------------------------------------------------------- #
# Case -> pipeline objects                                                     #
# --------------------------------------------------------------------------- #


def _alert(data: dict[str, Any]) -> Any:
    from src.models import Alert

    payload = {k: v for k, v in data.items() if v is not None or k in ("severity_raw",)}
    if isinstance(payload.get("ts"), str):
        payload["ts"] = datetime.fromisoformat(payload["ts"].replace("Z", "+00:00"))
    return Alert.model_validate(payload)


def _context(alert: Any, related: list[dict[str, Any]]) -> Any:
    from src.reasoning.context_window import CorrelationContext, RelatedAlert

    items = []
    lines = []
    for rel in related:
        ra = _alert(rel)
        items.append(RelatedAlert(alert=ra, matched_on=["host"]))
        bits = [f"[{ra.ts.isoformat()}]", f"severity={ra.severity.value}"]
        if ra.rule_description:
            bits.append(ra.rule_description)
        if ra.raw_log:
            bits.append(f"log={ra.raw_log}")
        bits.append(f"(id={ra.id})")
        lines.append(" ".join(bits))
    return CorrelationContext(
        alert_id=alert.id, related_alerts=items, summary_text="\n".join(lines), token_estimate=0, truncated=False
    )


def case_inputs(case: dict[str, Any]) -> tuple[Any, Any, list[str]]:
    """The exact inputs every system may see: alert, correlation context, log lines."""
    alert = _alert(case["alert"])
    return alert, _context(alert, case.get("related_alerts", [])), list(case.get("log_entries", []))


# --------------------------------------------------------------------------- #
# Systems                                                                      #
# --------------------------------------------------------------------------- #


def _base_record(case: dict[str, Any], system: str) -> dict[str, Any]:
    return {
        "case_id": case["case_id"],
        "family": case["family"],
        "variant": case["variant"],
        "split": case["split"],
        "tags": case.get("tags", []),
        "system": system,
        "expected_label": case["expected_label"],
    }


def run_baseline(system: str, cases: list[dict[str, Any]], dev_cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    majority = baselines.majority_label(dev_cases)
    records = []
    for case in cases:
        start = time.perf_counter()
        if system == "majority":
            predicted = baselines.predict_majority(case, majority)
        elif system == "rule":
            predicted = baselines.predict_rule(case)
        elif system == "ml":
            predicted = baselines.predict_ml(case)
        else:
            raise ValueError(system)
        record = _base_record(case, system)
        record.update(
            predicted_label=predicted,
            latency_s=time.perf_counter() - start,
            abstained=(system == "ml" and not case.get("ml_result")),
        )
        records.append(record)
    return records


def run_llm(cases: list[dict[str, Any]], triager: Any) -> list[dict[str, Any]]:
    """Triage every case with ``triager``; record raw and fail-safe outcomes."""
    from src.models.triage_result import IOCSupport
    from src.reasoning.decision_policy import classify_failure, resolve_triage

    records = []
    for case in cases:
        alert, context, logs = case_inputs(case)
        record = _base_record(case, "llm")
        start = time.perf_counter()
        result = None
        failure = None
        try:
            result = triager.triage(alert, context, log_entries=logs)
        except Exception as exc:  # noqa: BLE001 - every failure is data here
            failure = exc
        latency = time.perf_counter() - start

        ml = case.get("ml_result")
        decision = resolve_triage(result, ml, failure=failure)
        assessments = result.ioc_assessments if result is not None else []
        record.update(
            predicted_label=decision.final_verdict.value,
            llm_verdict=result.verdict.value if result is not None else None,
            llm_confidence=result.confidence if result is not None else None,
            schema_valid=result is not None,
            failure=classify_failure(failure).value if failure is not None else None,
            failure_message=(str(failure)[:500] if failure is not None else None),
            attempts=getattr(triager, "last_attempts", None),
            latency_s=latency,
            ioc_total=len(assessments),
            ioc_supported=sum(1 for a in assessments if a.support is IOCSupport.SUPPORTED),
            ioc_unsupported=sum(1 for a in assessments if a.support is IOCSupport.UNSUPPORTED),
            ioc_inferred=sum(1 for a in assessments if a.support is IOCSupport.INFERRED),
            needs_review=decision.needs_review,
            decision_reasons=decision.reasons,
            findings=len(result.findings) if result is not None else 0,
            assumptions=len(result.assumptions) if result is not None else 0,
        )
        records.append(record)
    return records


def llm_raw_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """View of LLM records scored on the raw verdict (failures -> insufficient_data)."""
    out = []
    for r in records:
        raw = dict(r)
        raw["predicted_label"] = r.get("llm_verdict") or "insufficient_data"
        raw["system"] = "llm_raw"
        out.append(raw)
    return out


# --------------------------------------------------------------------------- #
# Provenance                                                                   #
# --------------------------------------------------------------------------- #


@contextlib.contextmanager
def prompt_registry_override(prompts_dir: Path | None) -> Iterator[None]:
    """Temporarily point the prompt registry at ``prompts_dir`` (dev experiments)."""
    from src.reasoning import prompt_registry

    if prompts_dir is None:
        yield
        return
    previous = prompt_registry._registry_singleton
    prompt_registry._registry_singleton = prompt_registry.PromptRegistry(prompts_dir=prompts_dir)
    try:
        yield
    finally:
        prompt_registry._registry_singleton = previous


def _ollama_model_digest(host: str, model: str) -> str | None:
    try:
        import requests

        resp = requests.get(f"{host.rstrip('/')}/api/tags", timeout=5)
        for item in resp.json().get("models", []):
            if item.get("name") in (model, f"{model}:latest") or item.get("model") in (model, f"{model}:latest"):
                return item.get("digest")
    except Exception:  # noqa: BLE001 - provenance is best effort
        return None
    return None


def run_config(
    *, system: str, split: str, bench_dir: Path, seed: int, model: str | None, host: str | None,
    prompt_version: str | None, options: dict[str, Any] | None, prompts_dir: Path | None,
) -> dict[str, Any]:
    from src.evaluation.reporting import get_git_info, get_library_versions

    manifest_bytes = (bench_dir / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    config: dict[str, Any] = {
        "run_id": None,
        "system": system,
        "split": split,
        "benchmark_version": manifest.get("benchmark_version", BENCHMARK_VERSION),
        "benchmark_files": manifest["files"],
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "seed": seed,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "git": get_git_info(),
        "libraries": get_library_versions(),
    }
    if system == "llm":
        from src.reasoning.prompt_registry import get_prompt_registry

        artifact = get_prompt_registry().get("triage", prompt_version or "latest")
        retry = get_prompt_registry().get("triage-retry")
        config.update(
            backend="ollama",
            backend_host=host,
            model=model,
            model_digest=_ollama_model_digest(host or "", model or ""),
            prompt={"id": artifact.id, "version": artifact.version, "sha256": artifact.hash},
            retry_prompt={"id": retry.id, "version": retry.version, "sha256": retry.hash},
            prompts_dir=str(prompts_dir) if prompts_dir else "prompts/",
            generation_options=options or {},
        )
    return config


# --------------------------------------------------------------------------- #
# Entry point                                                                  #
# --------------------------------------------------------------------------- #


def evaluate(
    *,
    system: str,
    split: str,
    bench_dir: Path = DEFAULT_BENCH_DIR,
    out_dir: Path | None = DEFAULT_OUT_DIR,
    seed: int = 0,
    triager: Any = None,
    model: str | None = None,
    host: str | None = None,
    prompt_version: str | None = None,
    options: dict[str, Any] | None = None,
    prompts_dir: Path | None = None,
    max_cases: int | None = None,
    n_resamples: int = 1000,
) -> dict[str, Any]:
    """Run ``system`` on ``split``; return (and optionally write) config, records and metrics."""
    if system not in SYSTEMS:
        raise ValueError(f"system must be one of {SYSTEMS}")
    if split not in ("dev", "heldout"):
        raise ValueError("split must be 'dev' or 'heldout'")

    with prompt_registry_override(prompts_dir):
        cases = load_split(bench_dir, split)
        dev_cases = load_split(bench_dir, "dev")
        if max_cases:
            cases = cases[:max_cases]
        config = run_config(
            system=system, split=split, bench_dir=bench_dir, seed=seed, model=model, host=host,
            prompt_version=prompt_version, options=options, prompts_dir=prompts_dir,
        )
        start = time.perf_counter()
        if system == "llm":
            if triager is None:
                raise ValueError("system 'llm' needs a triager (see scripts/eval_triage_v2.py)")
            records = run_llm(cases, triager)
        else:
            records = run_baseline(system, cases, dev_cases)
        runtime = time.perf_counter() - start

    metrics: dict[str, Any] = {"system": system, "split": split, **summarize(records, seed=seed, n_resamples=n_resamples)}
    if system == "llm":
        metrics["llm_raw"] = summarize(llm_raw_records(records), seed=seed, n_resamples=n_resamples)
        metrics["failures"] = {
            kind: sum(1 for r in records if r.get("failure") == kind)
            for kind in sorted({r["failure"] for r in records if r.get("failure")})
        }
    if system == "ml":
        metrics["coverage"] = sum(1 for r in records if not r.get("abstained")) / len(records) if records else None
    config["runtime_seconds"] = runtime
    config["cases_evaluated"] = len(records)
    config["run_id"] = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{system}-{split}-{uuid.uuid4().hex[:6]}"

    if out_dir is not None:
        run_dir = Path(out_dir) / config["run_id"]
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "run_config.json").write_text(json.dumps(config, indent=2, default=str) + "\n", encoding="utf-8")
        with (run_dir / "predictions.jsonl").open("w", encoding="utf-8") as fh:
            for record in records:
                fh.write(json.dumps(record, default=str) + "\n")
        (run_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, default=str) + "\n", encoding="utf-8")
        config["run_dir"] = str(run_dir)

    return {"config": config, "records": records, "metrics": metrics}
