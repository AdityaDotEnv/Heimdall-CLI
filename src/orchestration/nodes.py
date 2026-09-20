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
        self.volatility_plugins = tuple(volatility_plugins)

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
        if self.detector is None:
            return skipped("no detector configured")

        alert = Alert.model_validate(state["alert"])
        classification = self.detector.predict_from_alerts([alert])
        return {
            "classification": _as_dict(classification),
            "__detail__": _describe(classification, "classification"),
        }

    # --- explain ---------------------------------------------------------- #

    @timed_node("explain")
    def explain(self, state: InvestigationState) -> NodeResult:
        """Attach feature attributions to the detection result."""
        if self.explainer is None:
            return skipped("no explainer configured")
        if not state.get("classification"):
            return skipped("nothing to explain; detection produced no classification")

        explanation = self.explainer.explain(state["classification"])
        return {"explanation": _as_dict(explanation), "__detail__": "attributions attached"}

    # --- reason ----------------------------------------------------------- #

    @timed_node("reason")
    def reason(self, state: InvestigationState) -> NodeResult:
        """Ask the LLM for a triage verdict, with correlation context."""
        if self.triager is None:
            return skipped("no triager configured")

        alert = Alert.model_validate(state["alert"])
        context = self.context_window.build(alert) if self.context_window is not None else None
        result = self.triager.triage(alert, context)
        payload = _as_dict(result)
        verdict = payload.get("verdict")
        confidence = payload.get("confidence")
        return {
            "triage": payload,
            "__detail__": f"verdict={verdict} confidence={confidence}",
        }

    # --- forensics -------------------------------------------------------- #

    @timed_node("forensics")
    def forensics(self, state: InvestigationState) -> NodeResult:
        """Run memory and disk forensics over whatever images were supplied."""
        memory_path = state.get("memory_image_path")
        disk_path = state.get("disk_image_path")
        if not memory_path and not disk_path:
            return skipped("no memory or disk image supplied")

        evidence: dict[str, Any] = {}
        problems: list[str] = []

        if memory_path and self.forensics_client is not None:
            try:
                evidence["volatility"] = {
                    plugin: self.forensics_client.run_plugin(memory_path, plugin)
                    for plugin in self.volatility_plugins
                }
                evidence["volatility_plugins_run"] = list(self.volatility_plugins)
            except Exception as exc:
                # One unusable image must not cost us the other.
                problems.append(f"memory: {type(exc).__name__}: {exc}")

        if disk_path and self.disk_client is not None:
            try:
                evidence["disk"] = _as_dict(self.disk_client.analyze(disk_path))
            except Exception as exc:
                problems.append(f"disk: {type(exc).__name__}: {exc}")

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
        if self.report_generator is None:
            return skipped("no report generator configured")

        from src.forensics.timeline import build_timeline
        from src.models.disk_forensics import DiskForensicResult

        alert = Alert.model_validate(state["alert"])
        evidence = state.get("forensics") or {}

        disk_payload = evidence.get("disk")
        timeline = build_timeline(
            volatility=evidence.get("volatility"),
            disk=DiskForensicResult(**disk_payload) if disk_payload else None,
            alerts=[alert],
        )

        report = self.report_generator.generate(
            alert,
            timeline,
            llm_summary=None,
            memory_image_path=state.get("memory_image_path"),
            disk_image_path=state.get("disk_image_path"),
            volatility_plugins_run=evidence.get("volatility_plugins_run", []),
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
