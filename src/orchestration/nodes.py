"""The six investigation nodes: ingest, detect, explain, reason, forensics, report.

Every collaborator is optional.  A deployment without trained detection models,
without a memory image, or without a reachable LLM still runs the graph and
produces a report from whatever evidence it did gather -- a partial
investigation is useful, a crashed one is not.  A layer that cannot run is
recorded in ``skipped``; a layer that tried and failed is recorded in
``errors``.  The two are kept apart because "we never looked" and "we looked
and it broke" mean different things to the analyst reading the result.
"""

from __future__ import annotations

import logging
import time
import traceback
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any

from src.models.alert import Alert
from src.orchestration.agents import (
    AnalysisAgent,
    DetectionAgent,
    ForensicsAgent,
    ReportingAgent,
)
from src.orchestration.state import InvestigationState, NodeStatus, NodeTiming

logger = logging.getLogger(__name__)

# A node result is the partial state it contributes.
NodeResult = dict[str, Any]


def _record(node: str, status: NodeStatus, started: float, started_at: str, detail: str = "") -> NodeTiming:
    duration_ms = round((time.perf_counter() - started) * 1000, 3)
    timing: NodeTiming = {
        "node": node,
        "status": status,
        "started_at": started_at,
        "duration_ms": duration_ms,
        "detail": detail,
    }
    logger.info("node=%s status=%s duration_ms=%.3f %s", node, status, duration_ms, detail)
    return timing


def timed_node(name: str) -> Callable[[Callable[..., NodeResult]], Callable[..., NodeResult]]:
    """Wrap a node so it always reports its latency and never escapes an exception.

    An unhandled exception inside one node would abandon the whole
    investigation and lose the evidence already gathered, so failures are
    turned into recorded errors and the graph carries on.
    """

    def decorator(function: Callable[..., NodeResult]) -> Callable[..., NodeResult]:
        def wrapper(self: Any, state: InvestigationState) -> NodeResult:
            started_at = datetime.now(timezone.utc).isoformat()
            started = time.perf_counter()
            try:
                result = function(self, state) or {}
            except Exception as exc:
                logger.exception("node %s failed", name)
                detail = f"{type(exc).__name__}: {exc}"
                return {
                    "timings": [_record(name, "error", started, started_at, detail)],
                    "errors": [f"{name}: {detail}"],
                }

            status: NodeStatus = "skipped" if result.pop("__skipped__", False) else "ok"
            detail = result.pop("__detail__", "")
            timings = [_record(name, status, started, started_at, detail)]
            merged: NodeResult = {"timings": timings}
            if status == "skipped":
                merged["skipped"] = [f"{name}: {detail}" if detail else name]
            merged.update(result)
            return merged

        wrapper.__name__ = function.__name__
        wrapper.__doc__ = function.__doc__
        return wrapper

    return decorator


def skipped(detail: str) -> NodeResult:
    """Mark a node as deliberately not run, with the reason."""
    return {"__skipped__": True, "__detail__": detail}


class InvestigationNodes:
    """Holds the collaborators the nodes call, so the graph itself stays pure.

    Each collaborator is duck-typed rather than imported concretely: the
    detection and XAI layers need trained model artefacts that a fresh
    checkout does not have, and importing them eagerly would make the
    orchestration layer unusable without them.
    """

    def __init__(
        self,
        *,
        alert_store: Any = None,
        context_window: Any = None,
        detector: Any = None,
        explainer: Any = None,
        triager: Any = None,
        forensics_client: Any = None,
        disk_client: Any = None,
        report_generator: Any = None,
        hallucination_guard: Any = None,
        volatility_plugins: Sequence[str] = ("pslist", "netscan", "malfind", "modscan"),
    ) -> None:
        self.alert_store = alert_store
        self.context_window = context_window
        self.detector = detector
        self.explainer = explainer
        self.triager = triager
        self.forensics_client = forensics_client
        self.disk_client = disk_client
        self.report_generator = report_generator
        self.hallucination_guard = hallucination_guard
        self.volatility_plugins = tuple(volatility_plugins)

        # The nodes are adapters: LangGraph state plumbing and latency
        # recording live here, the actual responsibilities live on the agents,
        # so the graph and the crew can never drift apart.
        self.detection_agent = DetectionAgent(detector=detector, explainer=explainer)
        self.analysis_agent = AnalysisAgent(triager=triager, context_window=context_window)
        self.forensics_agent = ForensicsAgent(
            forensics_client=forensics_client,
            disk_client=disk_client,
            volatility_plugins=self.volatility_plugins,
        )
        self.reporting_agent = ReportingAgent(report_generator=report_generator)

    # --- ingest ----------------------------------------------------------- #

    @timed_node("ingest")
    def ingest(self, state: InvestigationState) -> NodeResult:
        """Validate the incoming alert and persist it if a store is configured."""
        alert = Alert.model_validate(state["alert"])
        if self.alert_store is not None:
            self.alert_store.save_all([alert])
        return {
            "alert": alert.model_dump(mode="json"),
            "__detail__": f"alert={alert.id} severity={alert.severity.value}",
        }

    # --- detect ----------------------------------------------------------- #

    @timed_node("detect")
    def detect(self, state: InvestigationState) -> NodeResult:
        """Run the ML detection layer over the alert."""
        if not self.detection_agent.available:
            return skipped("no detector configured")

        alert = Alert.model_validate(state["alert"])

        sequence = [alert]
        if self.alert_store is not None:
            historical = self.alert_store.find_related(
                source_ip=alert.source_ip,
                user=alert.user,
                host=alert.agent_name or alert.agent_id,
                exclude_alert_id=alert.id,
                before=alert.ts,
                limit=19,
            )
            sequence = list(reversed(historical)) + [alert]

        # Run with explain=True when an explainer is configured so that
        # LSTMDetector.predict_sequence invokes LSTMExplainer internally and
        # populates ThreatClassification.feature_attributions / .explanation.
        # The explain node then lifts those fields into state without re-running.
        run_explain = self.explainer is not None
        classification = self.detection_agent.run(sequence, explain=run_explain)
        return {
            "classification": _as_dict(classification),
            "__detail__": _describe(classification, "classification"),
        }

    # --- explain ---------------------------------------------------------- #

    @timed_node("explain")
    def explain(self, state: InvestigationState) -> NodeResult:
        """Lift LIME/SHAP attributions from ThreatClassification into state.

        LSTMDetector.predict_sequence runs LSTMExplainer internally when
        explain=True is set in the detect node, populating
        ThreatClassification.feature_attributions and .explanation.  This
        node promotes those already-computed fields into the investigation
        state without re-running LIME, keeping latency cost to zero.
        """
        if self.explainer is None:
            return skipped("no explainer configured")
        raw = state.get("classification")
        if not raw:
            return skipped("nothing to explain; detection produced no classification")

        attributions = raw.get("feature_attributions", [])
        narrative = raw.get("explanation")
        if not attributions and not narrative:
            return skipped("detection ran without explain=True; no attributions available")

        explanation = {"feature_attributions": attributions, "narrative": narrative}
        detail = f"{len(attributions)} attributions" + (" + narrative" if narrative else "")
        return {"explanation": explanation, "__detail__": detail}

    # --- reason ----------------------------------------------------------- #

    @timed_node("reason")
    def reason(self, state: InvestigationState) -> NodeResult:
        """Ask the LLM for a triage verdict, with correlation context."""
        if not self.analysis_agent.available:
            return skipped("no triager configured")

        alert = Alert.model_validate(state["alert"])
        explanation = state.get("explanation")
        result = self.analysis_agent.run(alert, explanation=explanation)
        payload = _as_dict(result)
        verdict = payload.get("verdict")
        confidence = payload.get("confidence")

        node_result: NodeResult = {
            "triage": payload,
            "__detail__": f"verdict={verdict} confidence={confidence}",
        }

        if self.hallucination_guard is not None and result is not None:
            if "classification" in state and state["classification"]:
                from src.models.threat_classification import ThreatClassification
                ml_class = ThreatClassification.model_validate(state["classification"])
                conflict = self.hallucination_guard.check(
                    alert=alert,
                    triage_result=result,
                    ml_classification=ml_class,
                    triage_prompt=result.raw_prompt or "",
                    triage_response=result.raw_response or "",
                    input_text=result.input_text
                )
                if conflict is not None:
                    node_result["conflict"] = _as_dict(conflict)

        return node_result

    # --- forensics -------------------------------------------------------- #

    @timed_node("forensics")
    def forensics(self, state: InvestigationState) -> NodeResult:
        """Run memory and disk forensics over whatever images were supplied."""
        memory_path = state.get("memory_image_path")
        disk_path = state.get("disk_image_path")
        if not memory_path and not disk_path:
            return skipped("no memory or disk image supplied")

        # One unusable image must not cost us the other, so the agent returns
        # problems alongside whatever evidence it did recover.
        evidence, problems = self.forensics_agent.run(memory_path, disk_path)

        if not evidence:
            return skipped("; ".join(problems) or "no forensic client configured")

        result: NodeResult = {
            "forensics": evidence,
            "__detail__": f"sources={sorted(k for k in evidence if k in {'volatility', 'disk'})}",
        }
        if problems:
            result["errors"] = [f"forensics: {problem}" for problem in problems]
        return result

    # --- report ----------------------------------------------------------- #

    @timed_node("report")
    def report(self, state: InvestigationState) -> NodeResult:
        """Build the final ForensicReport from everything gathered."""
        if not self.reporting_agent.available:
            return skipped("no report generator configured")

        alert = Alert.model_validate(state["alert"])
        evidence = state.get("forensics") or {}
        timeline = self.reporting_agent.build_timeline(alert, evidence)

        report = self.reporting_agent.run(
            alert,
            evidence,
            memory_image_path=state.get("memory_image_path"),
            disk_image_path=state.get("disk_image_path"),
        )
        return {
            "report": _as_dict(report),
            "__detail__": f"events={len(timeline)} iocs={len(report.iocs)} confidence={report.confidence_score}",
        }


def _as_dict(value: Any) -> Any:
    """Coerce a collaborator's return value into checkpoint-safe plain data."""
    if value is None or isinstance(value, dict):
        return value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "__dataclass_fields__"):
        from dataclasses import asdict

        return asdict(value)
    return {"value": str(value)}


def _describe(value: Any, label: str) -> str:
    for attribute in ("label", "verdict", "prediction"):
        if (found := getattr(value, attribute, None)) is not None:
            confidence = getattr(value, "confidence", None)
            return f"{attribute}={found}" + (f" confidence={confidence}" if confidence is not None else "")
    return label
