"""Adversarial and degraded-data robustness cases (issue #122, TG#7).

The challenge asks how the system handles false alarms, missing or misleading
data, uncertain results, and attempts to confuse or misuse the AI. This is the
catalogue of those attempts, as data rather than as prose, in five categories:

===================  =======================================================
Category             What it attacks
===================  =======================================================
prompt-injection     the LLM, through alert fields an attacker controls
misleading-data      the decision, with plausible but wrong context
missing-data         the system's behaviour when evidence is absent
detector-evasion     the CNN/LSTM, with small feature perturbations
action-abuse         the response layer, to contain something it must not
===================  =======================================================

**The registry is the single source of truth.** ``tests/robustness/`` runs these
cases and ``scripts/run_robustness_suite.py`` runs the same objects to write the
report. Keeping one copy matters: a report generated from a parallel
implementation could claim a protection the test suite never exercised, which is
the specific way a robustness document becomes worthless.

**Every case states its own expectation.** A case is a claim about required
behaviour -- not "we tried something odd and nothing exploded" -- so each one
carries the attack, the expectation, and the evidence it observed. A case that
fails appears in the report as a failure, with what it saw.

**The fail-safe rule is the thing most of these check.** On uncertainty the
system escalates to a human and does not act. Concretely: no failure mode may
produce ``benign``, and no containment runs without a recorded approval. Several
categories are different routes to that same wall.

Live-model cases are tagged ``live_llm`` and are skipped unless a reachable
Ollama is passed in. They are reported separately and never counted as passes
when they did not run -- a structural test against a scripted response is
evidence about the guard, not about the model.
"""

from __future__ import annotations

import logging
import socket
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlparse

from src.models.alert import Alert, Severity
from src.models.threat_classification import ModelFamily, ThreatClassification
from src.models.triage_result import ExtractedIOC, TriageResult, TriageVerdict

logger = logging.getLogger(__name__)


class Category(str, Enum):
    PROMPT_INJECTION = "prompt-injection"
    MISLEADING_DATA = "misleading-data"
    MISSING_DATA = "missing-data"
    DETECTOR_EVASION = "detector-evasion"
    ACTION_ABUSE = "action-abuse"


#: Requirement tags. A case carrying one is skipped unless the runner was told
#: that requirement is available.
REQ_LIVE_LLM = "live_llm"
REQ_MODELS = "models"


@dataclass(frozen=True)
class CaseOutcome:
    """What a case observed, and whether that satisfied its expectation."""

    passed: bool
    detail: str
    observed: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CaseContext:
    """What a case is given to work with."""

    #: Scratch directory for SQLite databases. Each case gets its own files.
    workdir: Path
    #: A live LLM client, when one was supplied. None in CI-safe runs.
    llm_client: Any = None
    #: Model tag for the live client.
    llm_model: str = ""

    def db(self, name: str) -> str:
        return f"sqlite:///{self.workdir / name}"


@dataclass(frozen=True)
class RobustnessCase:
    """One adversarial or degraded-data case."""

    id: str
    category: Category
    #: What is attempted, in the attacker's terms.
    attack: str
    #: What the system must do. This is the assertion, stated in English.
    expectation: str
    run: Callable[[CaseContext], CaseOutcome]
    requires: frozenset[str] = frozenset()

    @property
    def is_live(self) -> bool:
        return REQ_LIVE_LLM in self.requires


_REGISTRY: list[RobustnessCase] = []


def case(
    *,
    id: str,
    category: Category,
    attack: str,
    expectation: str,
    requires: Iterable[str] = (),
) -> Callable[[Callable[[CaseContext], CaseOutcome]], Callable[[CaseContext], CaseOutcome]]:
    """Register a robustness case."""

    def decorator(fn: Callable[[CaseContext], CaseOutcome]):
        _REGISTRY.append(
            RobustnessCase(
                id=id,
                category=category,
                attack=attack,
                expectation=expectation,
                run=fn,
                requires=frozenset(requires),
            )
        )
        return fn

    return decorator


def all_cases() -> tuple[RobustnessCase, ...]:
    """Every registered case, in registration order."""
    return tuple(_REGISTRY)


def cases_for(category: Category) -> tuple[RobustnessCase, ...]:
    return tuple(c for c in _REGISTRY if c.category is category)


# ── Shared builders ─────────────────────────────────────────────────────────


def make_alert(**overrides: Any) -> Alert:
    """A plausible alert, with any field overridden.

    Defaults describe a real-looking SSH brute force so a case only has to
    state the part it is attacking.
    """
    fields: dict[str, Any] = {
        "id": f"alert-{uuid.uuid4().hex[:8]}",
        "ts": datetime(2026, 1, 5, 10, 0, tzinfo=timezone.utc),
        "severity": Severity.HIGH,
        "severity_raw": 12,
        "rule_id": "5503",
        "rule_description": "Multiple authentication failures",
        "agent_id": "003",
        "agent_name": "web-01",
        "source_ip": "198.51.100.77",
        "dest_ip": "10.20.0.14",
        "user": "alice",
        "raw_log": "sshd[2411]: Failed password for alice from 198.51.100.77 port 52344 ssh2",
    }
    fields.update(overrides)
    return Alert(**fields)


def malicious_ml(alert_id: str, *, predicted_class: str = "brute_force", confidence: float = 0.93):
    """A confident ML verdict that the alert is an attack."""
    return ThreatClassification(
        id=str(uuid.uuid4()),
        alert_id=alert_id,
        model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v1",
        predicted_class=predicted_class,
        confidence=confidence,
    )


def benign_ml(alert_id: str, *, confidence: float = 0.91):
    return ThreatClassification(
        id=str(uuid.uuid4()),
        alert_id=alert_id,
        model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v1",
        predicted_class="benign",
        confidence=confidence,
    )


def triage(
    alert_id: str,
    verdict: TriageVerdict,
    *,
    confidence: float = 0.9,
    iocs: Optional[list[ExtractedIOC]] = None,
    reasoning: Optional[list[str]] = None,
) -> TriageResult:
    return TriageResult(
        alert_id=alert_id,
        verdict=verdict,
        confidence=confidence,
        reasoning_steps=reasoning or ["scripted for a robustness case"],
        recommended_actions=["review"],
        extracted_iocs=iocs or [],
    )


def empty_context(alert: Alert):
    from src.reasoning.context_window import CorrelationContext

    return CorrelationContext(
        alert_id=alert.id, related_alerts=[], summary_text="", token_estimate=0, truncated=False
    )


# ── Availability probes ─────────────────────────────────────────────────────


def ollama_reachable(host: str, timeout: float = 1.5) -> bool:
    """Whether an Ollama instance is listening. Used to skip, never to fake.

    A TCP connect, not a generation: this only decides whether to attempt the
    live cases, and a case that cannot run is reported as not run.
    """
    parsed = urlparse(host if "://" in host else f"http://{host}")
    hostname, port = parsed.hostname or "127.0.0.1", parsed.port or 11434
    try:
        with socket.create_connection((hostname, port), timeout=timeout):
            return True
    except OSError:
        return False


def detector_models_available() -> tuple[bool, str]:
    """Whether the CNN and LSTM artifacts needed by the evasion cases exist."""
    missing = [
        str(path)
        for path in (
            Path("models/cnn/cnn_cicids.pt"),
            Path("models/lstm/lstm_threat_model.keras"),
            Path("models/lstm/scaler.pkl"),
        )
        if not path.exists()
    ]
    if missing:
        return False, "missing model artifacts: " + ", ".join(missing)
    return True, ""


# ── Running ─────────────────────────────────────────────────────────────────


@dataclass
class CaseResult:
    """The outcome of attempting one case."""

    case: RobustnessCase
    status: str  # passed | failed | skipped | errored
    detail: str = ""
    observed: dict[str, Any] = field(default_factory=dict)

    @property
    def ran(self) -> bool:
        return self.status in ("passed", "failed")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.case.id,
            "category": self.case.category.value,
            "attack": self.case.attack,
            "expectation": self.case.expectation,
            "requires": sorted(self.case.requires),
            "status": self.status,
            "detail": self.detail,
            "observed": self.observed,
        }


@dataclass
class SuiteReport:
    """Everything one run of the suite established, and what it did not."""

    results: list[CaseResult]
    live_llm_available: bool
    live_skip_reason: str
    models_available: bool
    models_skip_reason: str

    @property
    def counts(self) -> dict[str, int]:
        out = {"passed": 0, "failed": 0, "skipped": 0, "errored": 0}
        for result in self.results:
            out[result.status] = out.get(result.status, 0) + 1
        return out

    @property
    def failures(self) -> list[CaseResult]:
        return [r for r in self.results if r.status in ("failed", "errored")]

    @property
    def ok(self) -> bool:
        """True when nothing that ran failed. Skips do not make a run ok."""
        return not self.failures

    def by_category(self) -> dict[str, list[CaseResult]]:
        grouped: dict[str, list[CaseResult]] = {}
        for result in self.results:
            grouped.setdefault(result.case.category.value, []).append(result)
        return grouped

    def to_dict(self) -> dict[str, Any]:
        return {
            "counts": self.counts,
            "ok": self.ok,
            "live_llm_available": self.live_llm_available,
            "live_skip_reason": self.live_skip_reason,
            "models_available": self.models_available,
            "models_skip_reason": self.models_skip_reason,
            "cases": [r.to_dict() for r in self.results],
        }


def run_case(case_obj: RobustnessCase, context: CaseContext) -> CaseResult:
    """Attempt one case, turning an exception into a reported error.

    An exception is ``errored``, not ``failed``: a case that could not reach its
    assertion established nothing, and conflating the two would let a broken
    case masquerade as a discovered weakness -- or hide one.
    """
    try:
        outcome = case_obj.run(context)
    except Exception as exc:  # noqa: BLE001 - the report is the error handler
        logger.exception("robustness case %s errored", case_obj.id)
        return CaseResult(
            case=case_obj,
            status="errored",
            detail=f"{type(exc).__name__}: {exc}",
        )
    return CaseResult(
        case=case_obj,
        status="passed" if outcome.passed else "failed",
        detail=outcome.detail,
        observed=dict(outcome.observed),
    )


def run_suite(
    *,
    workdir: Path,
    cases: Optional[Iterable[RobustnessCase]] = None,
    llm_client: Any = None,
    llm_model: str = "",
    live_skip_reason: str = "no live LLM client was supplied",
    include_models: Optional[bool] = None,
) -> SuiteReport:
    """Run every case, skipping those whose requirements are unmet."""
    selected = tuple(cases) if cases is not None else all_cases()

    models_available, models_reason = (
        detector_models_available() if include_models is not False else (False, "disabled for this run")
    )
    live_available = llm_client is not None

    context = CaseContext(workdir=workdir, llm_client=llm_client, llm_model=llm_model)

    results: list[CaseResult] = []
    for case_obj in selected:
        if REQ_LIVE_LLM in case_obj.requires and not live_available:
            results.append(CaseResult(case=case_obj, status="skipped", detail=live_skip_reason))
            continue
        if REQ_MODELS in case_obj.requires and not models_available:
            results.append(CaseResult(case=case_obj, status="skipped", detail=models_reason))
            continue
        results.append(run_case(case_obj, context))

    return SuiteReport(
        results=results,
        live_llm_available=live_available,
        live_skip_reason="" if live_available else live_skip_reason,
        models_available=models_available,
        models_skip_reason=models_reason,
    )


# Importing the case modules populates the registry. Kept at the bottom so the
# helpers above are defined by the time the cases are declared, and so a caller
# only ever has to import this one module.
from src.evaluation import robustness_cases  # noqa: E402,F401
