"""Manual sanity-check for the hallucination guard against a real Ollama
instance (issue 18).

IMPORTANT:
    This script requires a running Ollama instance with the primary model
    and the configured secondary validator model both pulled. It makes
    REAL LLM API calls and is NOT part of the unit test suite (the unit
    tests in tests/reasoning/test_hallucination_guard.py mock the Ollama
    HTTP layer instead).

It runs two hand-crafted scenarios through `HallucinationGuard`:

  1. A conflict scenario — the (canned) primary triage verdict says
     "benign" while the ML classification says "attack" — to confirm the
     verdict cross-check fires and the secondary validator is actually
     called end-to-end.
  2. A hallucinated-IOC scenario — the (canned) triage result claims an
     IOC that never appeared in the alert data — to confirm the grounding
     check fires independently of the verdict comparison.

Usage (Linux/macOS):
    OLLAMA_HOST=http://localhost:11434 \\
    LLM_SECONDARY_VALIDATOR_MODEL=llama3.3 \\
        python scripts/demo_hallucination_guard.py

Usage (Windows PowerShell):
    $env:OLLAMA_HOST = "http://localhost:11434"
    $env:LLM_SECONDARY_VALIDATOR_MODEL = "llama3.3"
    python scripts/demo_hallucination_guard.py

Pass --no-store to skip writing to the (SQLite, ./demo_conflicts.db)
ConflictStore and just print the results.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config.settings import get_settings
from src.models import Alert, Severity
from src.models.threat_classification import ModelFamily, ThreatClassification
from src.models.triage_result import ExtractedIOC, TriageResult, TriageVerdict
from src.reasoning.conflict_store import ConflictStore
from src.reasoning.hallucination_guard import HallucinationGuard
from src.reasoning.llm_client import LLMClient, LLMClientError


def _alert() -> Alert:
    return Alert(
        id="demo-1",
        ts=datetime.now(timezone.utc),
        severity=Severity.HIGH,
        rule_description="sshd: failed password attempt",
        source_ip="203.0.113.42",
        dest_ip="10.0.0.5",
        user="root",
        agent_id="web-01",
        raw_log="Sep 09 12:00:00 web-01 sshd[1234]: Failed password for root from 203.0.113.42 port 22 ssh2",
    )


def _conflict_scenario_triage_result() -> tuple[TriageResult, str, str]:
    result = TriageResult(
        verdict=TriageVerdict.BENIGN,
        confidence=0.6,
        reasoning_steps=["Single failed login, no repeat attempts observed."],
        recommended_actions=["No action needed."],
        extracted_iocs=[ExtractedIOC(ioc_type="ip", value="203.0.113.42", context="source IP")],
    )
    prompt = "(canned demo prompt — see AlertTriager for the real one)"
    response = result.model_dump_json()
    return result, prompt, response


def _hallucinated_ioc_scenario_triage_result() -> tuple[TriageResult, str, str]:
    result = TriageResult(
        verdict=TriageVerdict.BENIGN,
        confidence=0.6,
        reasoning_steps=["Single failed login, no repeat attempts observed."],
        recommended_actions=["No action needed."],
        extracted_iocs=[
            ExtractedIOC(ioc_type="ip", value="203.0.113.42", context="source IP"),
            ExtractedIOC(ioc_type="domain", value="totally-invented.example", context="fabricated"),
        ],
    )
    prompt = "(canned demo prompt — see AlertTriager for the real one)"
    response = result.model_dump_json()
    return result, prompt, response


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-store", action="store_true", help="Skip persisting to ConflictStore")
    args = parser.parse_args()

    ollama_host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    settings = get_settings()
    secondary_model = settings.llm_secondary_validator_model

    print(f"Ollama host:      {ollama_host}")
    print(f"Secondary model:  {secondary_model}")
    print()

    llm_client = LLMClient(host=ollama_host, timeout=180.0, max_retries=1)
    store = None if args.no_store else ConflictStore(dsn="sqlite:///demo_conflicts.db")
    guard = HallucinationGuard(
        llm_client=llm_client,
        secondary_model=secondary_model,
        store=store,
        secondary_validation_enabled=settings.llm_secondary_validation_enabled,
        secondary_timeout=settings.llm_secondary_validation_timeout,
    )

    alert = _alert()
    ml_classification = ThreatClassification(
        id="demo-cls-1",
        alert_id=alert.id,
        model_family=ModelFamily.CNN_CICIDS2017,
        model_version="demo",
        predicted_class="attack",
        confidence=0.92,
    )

    print("=" * 70)
    print("Scenario 1: LLM says benign, ML model says attack (CONFLICT)")
    print("=" * 70)
    result, prompt, response = _conflict_scenario_triage_result()
    try:
        record = guard.check(
            alert,
            result,
            ml_classification,
            triage_prompt=prompt,
            triage_response=response,
        )
        print(f"status:               {record.status.value}")
        print(f"llm_says_malicious:   {record.llm_says_malicious}")
        print(f"ml_says_malicious:    {record.ml_says_malicious}")
        if record.secondary_validation:
            sv = record.secondary_validation
            print(f"secondary verdict:    {sv.verdict.value} (confidence={sv.confidence})")
            print(f"secondary reasoning:  {sv.reasoning}")
        else:
            print("secondary verdict:    (none — see warnings above/logs)")
    except LLMClientError as exc:
        print(f"ERROR calling Ollama: {exc}")

    print()
    print("=" * 70)
    print("Scenario 2: hallucinated IOC (verdicts agree, IOC still flagged)")
    print("=" * 70)
    result2, prompt2, response2 = _hallucinated_ioc_scenario_triage_result()
    benign_ml = ThreatClassification(
        id="demo-cls-2",
        alert_id=alert.id,
        model_family=ModelFamily.CNN_CICIDS2017,
        model_version="demo",
        predicted_class="benign",
        confidence=0.88,
    )
    try:
        record2 = guard.check(
            alert,
            result2,
            benign_ml,
            triage_prompt=prompt2,
            triage_response=response2,
        )
        print(f"status:               {record2.status.value}")
        print(f"hallucinated_iocs:    {[ioc.value for ioc in record2.hallucinated_iocs]}")
        if record2.secondary_validation:
            sv = record2.secondary_validation
            print(f"secondary verdict:    {sv.verdict.value} (confidence={sv.confidence})")
    except LLMClientError as exc:
        print(f"ERROR calling Ollama: {exc}")

    if store is not None:
        print()
        print(f"Conflicts persisted to demo_conflicts.db: {store.count()}")


if __name__ == "__main__":
    main()
