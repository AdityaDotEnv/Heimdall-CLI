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
        guard: Any = None,
        forensics_client: Any = None,
        disk_client: Any = None,
        report_generator: Any = None,
        detect_explain: bool = False,
        volatility_plugins: Sequence[str] = ("pslist", "netscan", "malfind", "modscan"),
    ) -> None:
        self.alert_store = alert_store
        self.context_window = context_window
        self.detector = detector
        self.explainer = explainer
        self.triager = triager
        self.guard = guard
        # When True, the detect node asks the detector for SHAP/LIME feature
        # attributions (slow on CPU) so they flow into the LLM triage prompt.
        self.detect_explain = detect_explain
        self.forensics_client = forensics_client
        self.disk_client = disk_client
        self.report_generator = report_generator
        self.volatility_plugins = tuple(volatility_plugins)

        # The nodes are adapters: LangGraph state plumbing and latency
        # recording live here, the actual responsibilities live on the agents,
        # so the graph and the crew can never drift apart.
        self.detection_agent = DetectionAgent(detector=detector, explainer=explainer)
        self.analysis_agent = AnalysisAgent(triager=triager, context_window=context_window, guard=guard)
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
        # Attributions are attached here (via the detector's own LIME explainer)
        # only when detect_explain is on; otherwise detection stays fast and the
        # LLM reasons over the verdict and confidence alone.
        classification = self.detection_agent.run(alert, explain=self.detect_explain)
        return {
            "classification": _as_dict(classification),
            "__detail__": _describe(classification, "classification"),
        }

    # --- explain ---------------------------------------------------------- #

    @timed_node("explain")
    def explain(self, state: InvestigationState) -> NodeResult:
        """Attach feature attributions to the detection result."""
        if self.explainer is None:
            # When detect_explain is on, the detector already attached SHAP/LIME
            # attributions during the detect node, so say that rather than the
            # misleading "no explainer configured".
            classification = state.get("classification")
            if self.detect_explain and isinstance(classification, dict) and classification.get("feature_attributions"):
                return skipped("attributions attached during detection")
            return skipped("no explainer configured")
        if not state.get("classification"):
            return skipped("nothing to explain; detection produced no classification")

        explanation = self.explainer.explain(state["classification"])
        return {"explanation": _as_dict(explanation), "__detail__": "attributions attached"}

    # --- reason ----------------------------------------------------------- #

    @timed_node("reason")
    def reason(self, state: InvestigationState) -> NodeResult:
        """Ask the LLM for a triage verdict, over the detection evidence.

        The CNN/LSTM classification (with any SHAP/LIME attributions the explain
        node attached) is reconstructed from state and passed to the triager, so
        the LLM reasons over the detector's output rather than the raw alert
        alone.  When a hallucination guard is configured, its cross-check of the
        verdict against the detector is run here and recorded as ``conflict``.
        """
        if not self.analysis_agent.available:
            return skipped("no triager configured")

        alert = Alert.model_validate(state["alert"])
        classification = _rebuild_classification(state)
        result, conflict = self.analysis_agent.run_checked(alert, classification)
        payload = _as_dict(result)
        verdict = payload.get("verdict") if isinstance(payload, dict) else None
        confidence = payload.get("confidence") if isinstance(payload, dict) else None

        node_result: NodeResult = {
            "triage": payload,
            "__detail__": f"verdict={verdict} confidence={confidence}",
        }
        if conflict is not None:
            conflict_payload = _as_dict(conflict)
            node_result["conflict"] = conflict_payload
            status = conflict_payload.get("status") if isinstance(conflict_payload, dict) else None
            node_result["__detail__"] += f" guard={status}"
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


def _rebuild_classification(state: InvestigationState) -> Any:
    """Reconstruct the detection ThreatClassification from checkpointed state.

    The detect node stores the bare classification; the explain node stores an
    enriched copy with SHAP/LIME attributions attached. Prefer the enriched one
    but fall back to the bare classification, and merge the explain node's
    attributions/narrative onto the base when only it carries them. Returns
    ``None`` when neither is present or the payload cannot be validated -- the
    reason node then triages without detection evidence rather than failing.
    """
    base = state.get("classification")
    enriched = state.get("explanation")

    candidate: dict[str, Any] | None = None
    if isinstance(base, dict) and base.get("predicted_class") is not None:
        candidate = dict(base)
    if isinstance(enriched, dict) and enriched.get("predicted_class") is not None:
        if candidate is None:
            candidate = dict(enriched)
        else:
            for key in ("feature_attributions", "explanation", "false_positive_likelihood"):
                if enriched.get(key):
                    candidate[key] = enriched[key]
    if candidate is None:
        return None

    try:
        from src.models.threat_classification import ThreatClassification

        return ThreatClassification.model_validate(candidate)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("could not rebuild classification for reasoning: %s", exc)
        return None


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
