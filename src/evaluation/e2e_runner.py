"""E2E scenario evaluation engine.

Loads scenario definitions from ``configs/e2e_scenarios.yaml``, generates
events through the enterprise event generator, converts them to Alert objects,
runs each through the production investigation pipeline, and writes a
structured JSON result artifact per scenario and seed.

Every run records:
- Component execution modes (real / mocked / simulated / unavailable).
- Per-node start/end timestamps and durations.
- Routing decisions and model outputs.
- Event-stream hash for determinism verification.
- A synthetic-evidence limitation label.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.models.alert import Alert, Severity
from src.orchestration.component_modes import ComponentModes, ExecutionMode, detect_modes

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
SCENARIO_CONFIG = ROOT / "configs" / "e2e_scenarios.yaml"
RESULTS_DIR = ROOT / "results" / "e2e"

# Synthetic-evidence limitation text (Phase 8 — overclaiming guard).
SYNTHETIC_LIMITATION = (
    "NOTICE: These results are from a synthetic evaluation scenario. "
    "Generated-scenario results constitute synthetic evaluation evidence "
    "and are NOT proof of real-world detection accuracy. Do not present "
    "these results as validation of production detection capability."
)


def load_scenario_config(path: Path | None = None) -> dict[str, Any]:
    """Load the scenario registry YAML."""
    config_path = path or SCENARIO_CONFIG
    with open(config_path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def hash_event_stream(events: list[dict]) -> str:
    """Produce a SHA-256 digest of the serialised event stream.

    Only fields that the scenario generator controls are hashed — UUIDs
    and timestamps that embed wall-clock time are stripped so the hash
    captures the *structure* of the stream, not the clock.
    """
    sanitised = []
    for event in events:
        copy = dict(event)
        copy.pop("id", None)
        copy.pop("timestamp", None)
        sanitised.append(json.dumps(copy, sort_keys=True, default=str))
    blob = "\n".join(sanitised).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _wazuh_event_to_alert(event: dict, index: int) -> Alert:
    """Convert a Wazuh-format event dict into a normalised Alert."""
    rule = event.get("rule", {})
    agent = event.get("agent", {})
    data = event.get("data", {})
    mitre = rule.get("mitre", {})

    level = rule.get("level", 0)
    if level >= 12:
        severity = Severity.CRITICAL
    elif level >= 9:
        severity = Severity.HIGH
    elif level >= 6:
        severity = Severity.MEDIUM
    elif level >= 3:
        severity = Severity.LOW
    else:
        severity = Severity.INFO

    ts_str = event.get("timestamp")
    if ts_str:
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except ValueError:
            ts = datetime.now(timezone.utc)
    else:
        ts = datetime.now(timezone.utc)

    alert_id = event.get("id") or f"synth-{index}"
    return Alert(
        id=alert_id,
        ts=ts,
        severity=severity,
        severity_raw=level,
        rule_id=rule.get("id"),
        rule_description=rule.get("description"),
        agent_id=agent.get("id"),
        agent_name=agent.get("name"),
        source_ip=data.get("srcip"),
        dest_ip=data.get("dstip"),
        user=data.get("dstuser"),
        decoder=event.get("decoder", {}).get("name"),
        location=event.get("location"),
        mitre_tactics=mitre.get("tactic", []),
        mitre_techniques=mitre.get("technique", []),
        raw_log=event.get("full_log"),
        source="synthetic",
    )


def generate_scenario_events(
    scenario_def: dict[str, Any],
    seed: int | None = None,
) -> list[dict]:
    """Generate events for a scenario using the enterprise event generator.

    Returns Wazuh-format event dicts.
    """
    from scripts.enterprise_event_generator.network import EnterpriseNetwork
    from scripts.enterprise_event_generator.events import (
        BENIGN_GENERATORS,
        brute_force,
        policy_violation,
    )
    from scripts.enterprise_event_generator.scenarios import SCENARIOS

    actual_seed = seed if seed is not None else scenario_def.get("seed", 42)
    rng = random.Random(actual_seed)
    net = EnterpriseNetwork(num_hosts=20, rng=random.Random(actual_seed))
    generator_name = scenario_def.get("generator", "benign_only")
    event_count = scenario_def.get("event_count") or 10

    if generator_name == "benign_only":
        events = []
        for _ in range(event_count):
            gen = rng.choice(BENIGN_GENERATORS)
            events.append(gen(net, rng))
        return events

    elif generator_name == "brute_force":
        return brute_force(net, rng, num_attempts=event_count)

    elif generator_name == "policy_violation":
        return [policy_violation(net, rng) for _ in range(event_count)]

    elif generator_name == "malformed":
        # Return deliberately malformed event dicts.
        return [{"id": "", "rule": {}, "agent": {}}]

    elif generator_name in ("apt_intrusion", "ransomware", "insider_threat", "supply_chain"):
        # Map underscored names to scenario registry keys.
        scenario_key = generator_name.replace("_", "-")
        if scenario_key in SCENARIOS:
            result = SCENARIOS[scenario_key](net, rng)
            return result.events
        # Fallback: brute force.
        return brute_force(net, rng, num_attempts=event_count)

    else:
        logger.warning("Unknown generator '%s', falling back to benign_only", generator_name)
        events = []
        for _ in range(event_count):
            gen = rng.choice(BENIGN_GENERATORS)
            events.append(gen(net, rng))
        return events


class ScenarioResult:
    """Structured result of running one scenario."""

    def __init__(
        self,
        scenario_name: str,
        scenario_def: dict[str, Any],
        seed: int,
    ) -> None:
        self.scenario_name = scenario_name
        self.scenario_def = scenario_def
        self.seed = seed
        self.scenario_version = "1.0.0"
        self.event_stream_hash: str = ""
        self.component_modes: ComponentModes | None = None
        self.node_timings: list[dict] = []
        self.routing_decisions: list[str] = []
        self.model_outputs: dict[str, Any] = {}
        self.validator_outputs: dict[str, Any] = {}
        self.errors: list[str] = []
        self.retry_counts: dict[str, int] = {}
        self.evidence_references: list[str] = []
        self.final_state: dict[str, Any] = {}
        self.report_completeness: dict[str, bool] = {}
        self.checkpoint_resume_status: str = "not_tested"
        self.wall_time_seconds: float = 0.0
        self.started_at: str = ""
        self.completed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario_name,
            "scenario_version": self.scenario_version,
            "seed": self.seed,
            "event_stream_hash": self.event_stream_hash,
            "component_modes": self.component_modes.to_dict() if self.component_modes else {},
            "synthetic_evaluation_notice": SYNTHETIC_LIMITATION,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "wall_time_seconds": self.wall_time_seconds,
            "node_timings": self.node_timings,
            "routing_decisions": self.routing_decisions,
            "model_outputs": self.model_outputs,
            "validator_outputs": self.validator_outputs,
            "errors": self.errors,
            "retry_counts": self.retry_counts,
            "evidence_references": self.evidence_references,
            "final_investigation_state": _safe_serialise(self.final_state),
            "report_completeness": self.report_completeness,
            "checkpoint_resume_status": self.checkpoint_resume_status,
        }

    def save(self, output_dir: Path | None = None) -> Path:
        """Write the result artifact to disk."""
        out = output_dir or RESULTS_DIR
        out.mkdir(parents=True, exist_ok=True)
        filename = f"{self.scenario_name}_{self.seed}.json"
        path = out / filename
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, default=str)
        logger.info("Saved result artifact: %s", path)
        return path


def run_scenario(
    scenario_name: str,
    scenario_def: dict[str, Any],
    *,
    seed: int | None = None,
    use_real_ollama: bool = False,
    output_dir: Path | None = None,
) -> ScenarioResult:
    """Execute a single scenario and return its structured result.

    Uses the production pipeline: DetectionService → InvestigationNodes →
    build_graph → InvestigationRunner.
    """
    actual_seed = seed if seed is not None else scenario_def.get("seed", 42)
    result = ScenarioResult(scenario_name, scenario_def, actual_seed)
    result.started_at = datetime.now(timezone.utc).isoformat()
    wall_start = time.monotonic()

    # 1. Generate events
    events = generate_scenario_events(scenario_def, actual_seed)
    result.event_stream_hash = hash_event_stream(events)

    if not events:
        result.errors.append("No events generated")
        result.completed_at = datetime.now(timezone.utc).isoformat()
        result.wall_time_seconds = time.monotonic() - wall_start
        result.save(output_dir)
        return result

    # 2. Convert the first event to an Alert (the pipeline processes one alert)
    try:
        alert = _wazuh_event_to_alert(events[0], 0)
    except Exception as exc:
        result.errors.append(f"Alert conversion failed: {exc}")
        result.completed_at = datetime.now(timezone.utc).isoformat()
        result.wall_time_seconds = time.monotonic() - wall_start
        result.save(output_dir)
        return result

    # 3. Wire collaborators based on scenario
    force_missing = scenario_def.get("force_missing", [])
    inject_failure = scenario_def.get("inject_failure")

    detector = None
    explainer = None
    triager = None
    report_gen = None
    detection_service = None
    hallucination_guard = None
    forensics_client = None
    disk_client = None
    context_window_shim = None
    use_stub = False

    # Detection
    if "detection" not in force_missing:
        try:
            from src.detection.lstm_detector import LSTMDetector
            from src.detection.service import DetectionService

            lstm = LSTMDetector()
            lstm._ensure_loaded()
            detection_service = DetectionService(lstm_detector=lstm)
            logger.info("DetectionService loaded with LSTM")
        except Exception as exc:
            logger.warning("DetectionService unavailable: %s", exc)

    # Explainability
    if detection_service is not None and "explainability" not in force_missing:
        try:
            from src.xai.lime_explainer import LSTMExplainer
            explainer = LSTMExplainer(
                detector=detection_service.lstm_detector
            )
        except Exception as exc:
            logger.warning("Explainer unavailable: %s", exc)

    # Reasoning (LLM triage)
    if inject_failure and inject_failure.get("component") == "reasoning":
        if inject_failure.get("failure_type") == "timeout":
            # Wire a triager that always times out
            triager = _make_timeout_triager()
            use_stub = True
    elif use_real_ollama:
        triager = _try_build_real_triager()
    else:
        triager = _make_stub_triager(scenario_def)
        use_stub = True

    # Validation (hallucination guard)
    if inject_failure and inject_failure.get("component") == "validation":
        if inject_failure.get("failure_type") == "conflict":
            hallucination_guard = _make_conflict_guard()
    # else: leave None — guard is optional

    # Forensics
    if inject_failure and inject_failure.get("component") == "forensics":
        if inject_failure.get("failure_type") == "plugin_crash":
            forensics_client = _make_failing_forensics_client()

    # Report generator
    try:
        from src.forensics.report import ReportGenerator
        report_gen = ReportGenerator()
    except Exception as exc:
        logger.warning("ReportGenerator unavailable: %s", exc)

    # Context window shim for the triager
    if triager is not None:
        try:
            from src.reasoning.context_window import CorrelationContext

            class _EmptyContextWindow:
                def build(self, alert_obj):
                    return CorrelationContext(
                        alert_id=alert_obj.id,
                        related_alerts=[],
                        summary_text="(synthetic evaluation — no related alerts)",
                        token_estimate=0,
                        truncated=False,
                    )

            context_window_shim = _EmptyContextWindow()
        except Exception:
            pass

    # 4. Determine component modes
    memory_image_path = None
    disk_image_path = None
    if "forensics_image" not in force_missing:
        # Only supply an image when forensics client is available
        if forensics_client is not None:
            memory_image_path = "/synthetic/evidence/memdump.raw"

    modes = detect_modes(
        detection_service=detection_service,
        detector=detector,
        explainer=explainer,
        triager=triager,
        hallucination_guard=hallucination_guard,
        forensics_client=forensics_client,
        disk_client=disk_client,
        report_generator=report_gen,
        use_stub_triager=use_stub,
        memory_image_path=memory_image_path,
        disk_image_path=disk_image_path,
    )
    result.component_modes = modes

    # 5. Build and run the graph
    try:
        from src.orchestration.nodes import InvestigationNodes
        from src.orchestration.graph import build_graph, InvestigationRunner

        nodes = InvestigationNodes(
            detection_service=detection_service,
            detector=detector,
            explainer=explainer,
            triager=triager,
            context_window=context_window_shim,
            report_generator=report_gen,
            hallucination_guard=hallucination_guard,
            forensics_client=forensics_client,
            disk_client=disk_client,
        )

        app = build_graph(nodes)
        runner = InvestigationRunner(app)
        final_state = runner.run(
            alert,
            memory_image_path=memory_image_path,
            disk_image_path=disk_image_path,
        )

        # 6. Extract results from final state
        result.final_state = dict(final_state)
        result.node_timings = final_state.get("timings", [])
        result.errors.extend(final_state.get("errors", []))

        # Routing decisions
        triage = final_state.get("triage")
        triage_decision = final_state.get("triage_decision")
        if triage:
            result.routing_decisions.append(
                f"verdict={triage.get('verdict')} confidence={triage.get('confidence')}"
            )
            result.model_outputs["triage"] = triage
        if triage_decision:
            result.routing_decisions.append(
                f"final_verdict={triage_decision.get('final_verdict')} "
                f"needs_review={triage_decision.get('needs_review')}"
            )
            result.validator_outputs["triage_decision"] = triage_decision

        # Conflict info
        conflict = final_state.get("conflict")
        if conflict:
            result.validator_outputs["conflict"] = conflict
            result.evidence_references.append("conflict detected")

        # Detection results
        detection = final_state.get("detection")
        if detection:
            result.model_outputs["detection"] = detection

        # Report completeness
        report = final_state.get("report")
        if report:
            result.report_completeness = {
                "has_report_id": bool(report.get("report_id")),
                "has_alert_id": bool(report.get("alert_id")),
                "has_status": bool(report.get("status")),
                "has_timeline": bool(report.get("timeline")),
                "has_iocs": isinstance(report.get("iocs"), list),
                "has_confidence_score": report.get("confidence_score") is not None,
                "has_exec_summary": report.get("exec_summary") is not None,
            }

        # Evidence references from skipped/timings
        for timing in result.node_timings:
            if timing.get("status") == "ok":
                result.evidence_references.append(
                    f"{timing['node']} completed successfully"
                )
            elif timing.get("status") == "skipped":
                result.evidence_references.append(
                    f"{timing['node']} skipped: {timing.get('detail', '')}"
                )
        if result.node_timings:
            result.evidence_references.insert(0, "alert ingested successfully")

    except Exception as exc:
        result.errors.append(f"Pipeline execution failed: {exc}")
        logger.exception("Scenario %s failed", scenario_name)

    result.completed_at = datetime.now(timezone.utc).isoformat()
    result.wall_time_seconds = round(time.monotonic() - wall_start, 3)
    result.save(output_dir)
    return result


# ---------------------------------------------------------------------------
# Stub/mock collaborators for CI without real models
# ---------------------------------------------------------------------------

def _make_stub_triager(scenario_def: dict) -> Any:
    """Create a deterministic triager stub for regression testing."""
    from src.models.triage_result import TriageResult, TriageVerdict

    expected_routing = scenario_def.get("expected_routing", "escalation")
    if expected_routing == "benign_fast_path":
        verdict = TriageVerdict.BENIGN
        confidence = 0.95
    elif expected_routing == "insufficient_data":
        verdict = TriageVerdict.INSUFFICIENT_DATA
        confidence = 0.5
    elif expected_routing == "missing_verdict":
        verdict = TriageVerdict.INSUFFICIENT_DATA
        confidence = 0.3
    else:
        verdict = TriageVerdict.ESCALATE
        confidence = 0.9

    class StubTriager:
        """Deterministic triager that returns a fixed verdict."""

        def triage(self, alert, context=None, explanation=None):
            return TriageResult(
                alert_id=alert.id,
                verdict=verdict,
                confidence=confidence,
                reasoning_steps=["[stub] deterministic evaluation verdict"],
                recommended_actions=["review synthetic evaluation results"],
                extracted_iocs=[],
            )

    return StubTriager()


def _make_timeout_triager() -> Any:
    """Create a triager that simulates an LLM timeout."""
    from src.reasoning.llm_client import LLMClientError

    class TimeoutTriager:
        def triage(self, alert, context=None, explanation=None):
            raise LLMClientError("simulated LLM timeout")

    return TimeoutTriager()


def _make_conflict_guard() -> Any:
    """Create a hallucination guard that always reports a conflict."""
    from src.models.conflict import ConflictRecord, ConflictStatus

    class ConflictGuard:
        def check(self, alert, triage_result, ml_classification,
                  triage_prompt, triage_response, input_text=None, **kwargs):
            return ConflictRecord(
                id="synth-conflict",
                alert_id=alert.id,
                status=ConflictStatus.CONFLICT,
                llm_verdict="escalate",
                llm_confidence=0.9,
                llm_says_malicious=True,
                ml_model_family="lstm_nslkdd",
                ml_predicted_class="benign",
                ml_says_malicious=False,
                ml_confidence=0.85,
                detected_at=datetime.now(timezone.utc),
                triage_prompt=triage_prompt or "",
                triage_response=triage_response or "",
            )

    return ConflictGuard()


def _make_failing_forensics_client() -> Any:
    """Create a forensics client that always crashes."""

    class FailingForensicsClient:
        def run_plugin(self, image_path, plugin_name):
            raise RuntimeError(f"Simulated Volatility plugin crash: {plugin_name}")

    return FailingForensicsClient()


def _try_build_real_triager() -> Any | None:
    """Try to connect to a real Ollama instance for LLM triage."""
    try:
        from src.reasoning.llm_client import LLMClient
        from src.reasoning.triage import AlertTriager

        host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        model = os.environ.get("LLM_PRIMARY_MODEL", "phi4-mini")
        import urllib.request
        urllib.request.urlopen(f"{host}/api/tags", timeout=3)
        timeout = float(os.environ.get("LLM_TIMEOUT_SECONDS", "180"))
        client = LLMClient(host=host, timeout=timeout, max_retries=0)
        triager = AlertTriager(llm_client=client, model=model)
        logger.info("Real LLM triager connected (model=%s)", model)
        return triager
    except Exception as exc:
        logger.warning("Real LLM triager unavailable: %s", exc)
        return None


def _safe_serialise(obj: Any) -> Any:
    """Make an object JSON-safe."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, dict):
        return {k: _safe_serialise(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_safe_serialise(item) for item in obj]
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    if isinstance(obj, set):
        return list(obj)
    return str(obj)
