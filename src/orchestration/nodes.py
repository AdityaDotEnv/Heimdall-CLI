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
    AgentError,
    AnalysisAgent,
    DetectionAgent,
    ForensicsAgent,
    ReportingAgent,
)
from src.orchestration.enrichment import EnrichmentAgent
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

            error_detail = result.pop("__error__", None)
            status: NodeStatus = "skipped" if result.pop("__skipped__", False) else "ok"
            detail = result.pop("__detail__", "")
            if error_detail:
                # The node failed but still contributes state (e.g. a fail-safe
                # triage decision); record it as an error, not as success.
                status = "error"
                detail = error_detail
            timings = [_record(name, status, started, started_at, detail)]
            merged: NodeResult = {"timings": timings}
            if status == "skipped":
                merged["skipped"] = [f"{name}: {detail}" if detail else name]
            if status == "error":
                merged["errors"] = [f"{name}: {detail}"]
            merged.update(result)
            return merged

        wrapper.__name__ = function.__name__
        wrapper.__doc__ = function.__doc__
        return wrapper

    return decorator


def skipped(detail: str) -> NodeResult:
    """Mark a node as deliberately not run, with the reason."""
    return {"__skipped__": True, "__detail__": detail}


class _DecisionView:
    """Attribute access over the triage decision dict held in graph state.

    `recommend_actions` reads `final_verdict`, `confidence` and `needs_review`
    as attributes because it is also called with a real TriageDecision. The
    graph stores state as plain dicts so LangGraph can checkpoint it, so this
    bridges the two without either side having to know about the other.
    """

    __slots__ = ("_data",)

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    @property
    def final_verdict(self) -> Any:
        return self._data.get("final_verdict")

    @property
    def confidence(self) -> float:
        return float(self._data.get("confidence") or 0.0)

    @property
    def needs_review(self) -> bool:
        return bool(self._data.get("needs_review"))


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
        detection_service: Any = None,
        ti_client: Any = None,
        approval_gate: Any = None,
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
        self.detection_service = detection_service
        self.ti_client = ti_client
        self.volatility_plugins = tuple(volatility_plugins)

        # The nodes are adapters: LangGraph state plumbing and latency
        # recording live here, the actual responsibilities live on the agents,
        # so the graph and the crew can never drift apart.
        self.enrichment_agent = EnrichmentAgent(ti_client=ti_client)
        self.detection_agent = DetectionAgent(
            detector=detector,
            explainer=explainer,
            detection_service=detection_service,
        )
        self.analysis_agent = AnalysisAgent(triager=triager, context_window=context_window)
        self.forensics_agent = ForensicsAgent(
            forensics_client=forensics_client,
            disk_client=disk_client,
            volatility_plugins=self.volatility_plugins,
        )
        self.reporting_agent = ReportingAgent(report_generator=report_generator)
        # Optional: without a gate the respond node skips, so an
        # investigation still completes on a deployment that has not
        # enabled the response layer.
        self.approval_gate = approval_gate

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

    # --- enrich ----------------------------------------------------------- #

    @timed_node("enrich")
    def enrich(self, state: InvestigationState) -> NodeResult:
        """Attach threat-intelligence context for the alert's indicators.

        Enrichment is advisory. A provider outage, a rate limit or an alert
        with nothing lookup-worthy all produce a skip, never an error -- the
        investigation continues on the evidence it already has.
        """
        if not self.enrichment_agent.available:
            return skipped("no threat-intel client configured")

        alert = Alert.model_validate(state["alert"])
        enrichment, problems = self.enrichment_agent.run(alert)

        if not enrichment:
            reason = "; ".join(problems) if problems else "no enrichable indicators on this alert"
            return skipped(reason)

        detail = (
            f"indicators={enrichment['indicator_count']} "
            f"flagged={enrichment['malicious_count']} "
            f"cached={enrichment['cache_hits']}"
        )
        return {"enrichment": enrichment, "__detail__": detail}

    # --- detect ----------------------------------------------------------- #

    @timed_node("detect")
    def detect(self, state: InvestigationState) -> NodeResult:
        """Run the ML detection layer over the alert.

        Uses DetectionService for buffered LSTM + stateless CNN.
        Stores results under 'detection' (new) and 'classification'
        (backward-compat, primary result) state keys.
        """
        if not self.detection_agent.available:
            return skipped("no detector configured")

        alert = Alert.model_validate(state["alert"])
        run_explain = self.explainer is not None
        result = self.detection_agent.run(alert, explain=run_explain)

        if result is None:
            return skipped("detection returned no result")

        # DetectionResult (new path) vs ThreatClassification (legacy)
        if hasattr(result, "to_dict"):
            detection_dict = result.to_dict()
            # Backward compat: 'classification' = primary result, but only an
            # authoritative one. A verdict computed from a partially mapped
            # input is advisory: it stays visible under 'detection' and is
            # never promoted to the classification downstream layers act on.
            primary = result.primary()
            authoritative = primary is not None and _authoritative(primary)
            classification_dict = _as_dict(primary) if authoritative else None
            detail = f"status={result.status} buffer={result.buffer_depth}"
            if primary:
                detail += f" {_describe(primary, 'primary')}"
                if not authoritative:
                    detail += " (advisory: input only partially mapped)"
            if result.status == "insufficient_data":
                reasons = [
                    f"{model}: {mapping.get('reason')}"
                    for model, mapping in (("lstm", detection_dict.get("lstm_mapping")), ("cnn", detection_dict.get("cnn_mapping")))
                    if mapping and mapping.get("reason")
                ]
                if reasons:
                    detail += " -- " + "; ".join(reasons)
        else:
            detection_dict = {"lstm": _as_dict(result), "cnn": None, "status": "ready", "buffer_depth": 0}
            classification_dict = _as_dict(result) if _authoritative(result) else None
            detail = _describe(result, "classification")

        return {
            "detection": detection_dict,
            "classification": classification_dict,
            "__detail__": detail,
        }

    # --- explain ---------------------------------------------------------- #

    @timed_node("explain")
    def explain(self, state: InvestigationState) -> NodeResult:
        """Lift LIME/SHAP attributions from ThreatClassification into state.

        Reads from either the new 'detection' dict (checking lstm then cnn
        sub-results) or the legacy 'classification' key for backward compat.
        """
        if self.explainer is None:
            return skipped("no explainer configured")

        # Try new-shape detection dict first, fall back to classification
        raw = state.get("classification")
        detection = state.get("detection")
        failures: list[str] = []
        if detection:
            # Prefer LSTM attributions (sequence-level), fall back to CNN.
            # A failed explanation is never lifted as evidence (issue #136), and
            # attributions of a non-authoritative (partially mapped) result are
            # withheld: they would reach the LLM as if they were evidence (#134).
            withheld = False
            for model_key in ("lstm", "cnn"):
                sub = detection.get(model_key)
                if not sub:
                    continue
                provenance = sub.get("explanation_provenance") or {}
                if provenance.get("status") == "failed":
                    failures.append(f"{model_key}: {provenance.get('failure_reason')}")
                    continue
                if sub.get("feature_attributions") or sub.get("explanation"):
                    if not _authoritative(sub):
                        withheld = True
                        continue
                    raw = sub
                    break
            if raw is state.get("classification") and failures:
                raw = None
            if raw is None and withheld:
                return skipped("attributions withheld: detector input was only partially mapped")

        if not raw:
            if failures:
                return skipped("explanation failed: " + "; ".join(failures))
            return skipped("nothing to explain; detection produced no classification")

        provenance = raw.get("explanation_provenance") or {}
        if provenance.get("status") == "failed":
            return skipped(f"explanation failed: {provenance.get('failure_reason')}")

        attributions = raw.get("feature_attributions", [])
        narrative = raw.get("explanation")
        if not attributions and not narrative:
            return skipped("detection ran without explain=True; no attributions available")

        explanation = {"feature_attributions": attributions, "narrative": narrative}
        if provenance:
            explanation["provenance"] = provenance
        detail = f"{len(attributions)} attributions" + (" + narrative" if narrative else "")
        return {"explanation": explanation, "__detail__": detail}

    # --- reason ----------------------------------------------------------- #

    @timed_node("reason")
    def reason(self, state: InvestigationState) -> NodeResult:
        """Ask the LLM for a triage verdict, with correlation context."""
        if not self.analysis_agent.available:
            return skipped("no triager configured")

        from src.models.threat_classification import ThreatClassification
        from src.reasoning.decision_policy import resolve_triage

        alert = Alert.model_validate(state["alert"])
        explanation = state.get("explanation")

        # Read primary classification from new detection shape or legacy key.
        # Only an authoritative ML result counts as an ML opinion (issue #134):
        # a partially mapped or unsupported input is not "ML says benign".
        cls_dict = state.get("classification")
        if not cls_dict:
            detection = state.get("detection") or {}
            cls_dict = detection.get("lstm") or detection.get("cnn")
        if cls_dict and not _authoritative(cls_dict):
            cls_dict = None
        ml_class: Any = None
        if cls_dict:
            try:
                ml_class = ThreatClassification.model_validate(cls_dict)
            except Exception:  # noqa: BLE001 - a non-conforming detector payload
                # still counts as an ML opinion for the decision policy, but the
                # guard (which needs a ThreatClassification) cannot use it.
                ml_class = cls_dict

        try:
            result = self.analysis_agent.run(alert, explanation=explanation)
        except AgentError as exc:
            # An LLM that is slow, busy or unreachable degrades the
            # investigation; it does not invalidate it. Ingestion, detection,
            # XAI and reporting still stand, so the run continues without a
            # verdict rather than aborting with a traceback. Anything else --
            # a malformed response, a schema violation, a bug -- is a real
            # failure and still surfaces as an error. Either way the
            # fail-safe decision is insufficient_data, never benign.
            from src.reasoning.llm_client import LLMClientError

            decision = resolve_triage(None, ml_class, failure=exc).model_dump(mode="json")
            if isinstance(exc.__cause__, LLMClientError):
                logger.warning("triage unavailable, continuing without a verdict: %s", exc.__cause__)
                return {
                    **skipped(f"triage unavailable: {exc.__cause__}"),
                    "triage_decision": decision,
                }
            return {
                "triage_decision": decision,
                "__error__": f"{type(exc).__name__}: {exc}",
            }
        payload = _as_dict(result)
        verdict = payload.get("verdict")
        confidence = payload.get("confidence")

        node_result: NodeResult = {
            "triage": payload,
            "__detail__": f"verdict={verdict} confidence={confidence}",
        }

        conflict = None
        guard_error: str | None = None
        if self.hallucination_guard is not None and result is not None and isinstance(ml_class, ThreatClassification):
            try:
                conflict = self.hallucination_guard.check(
                    alert=alert,
                    triage_result=result,
                    ml_classification=ml_class,
                    triage_prompt=result.raw_prompt or "",
                    triage_response=result.raw_response or "",
                    input_text=result.input_text
                )
            except Exception as exc:  # noqa: BLE001 - a guard failure must not discard the verdict
                guard_error = f"hallucination guard failed: {type(exc).__name__}: {exc}"
                logger.warning(guard_error)
            if conflict is not None:
                node_result["conflict"] = _as_dict(conflict)

        decision = resolve_triage(result, ml_class, conflict if hasattr(conflict, "status") else None)
        if guard_error:
            decision.needs_review = True
            decision.reasons.append(guard_error)
            node_result["errors"] = [f"reason: {guard_error}"]
        node_result["triage_decision"] = decision.model_dump(mode="json")
        if decision.final_verdict.value != verdict or decision.needs_review:
            node_result["__detail__"] += (
                f" final={decision.final_verdict.value}" + (" needs_review" if decision.needs_review else "")
            )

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

    # --- respond ---------------------------------------------------------- #

    @timed_node("respond")
    def respond(self, state: InvestigationState) -> NodeResult:
        """Propose containment, and run only what policy permits.

        Sits after forensics so a recommendation is made on the full evidence,
        and before report so the report can state what was contained. Nothing
        here executes a HIGH-risk action: those become pending approvals and
        the investigation finishes without waiting on a human, because
        blocking the graph on a console that may be unattended would stall
        every later alert behind it.
        """
        if self.approval_gate is None:
            return skipped("no response layer configured")

        decision = state.get("triage_decision")
        if not decision:
            return skipped("no triage decision to act on")

        from src.response.recommend import recommend_actions

        alert = state["alert"]
        conflict = state.get("conflict") or {}
        guard_status = conflict.get("status")

        recommendations = recommend_actions(
            alert,
            _DecisionView(decision),
            guard_flagged=bool(conflict.get("hallucinated_iocs")) or guard_status == "conflict",
        )
        if not recommendations:
            return skipped(f"no containment warranted for verdict={decision.get('final_verdict')}")

        executed: list[dict[str, Any]] = []
        pending: list[dict[str, Any]] = []
        for recommendation in recommendations:
            outcome = self.approval_gate.submit(
                recommendation,
                investigation_id=state.get("investigation_id"),
                alert_id=alert.get("id"),
                verdict=decision.get("final_verdict"),
                confidence=decision.get("confidence"),
                guard_status=guard_status,
                alert_summary=alert.get("rule_description"),
            )
            entry = {
                "request_id": outcome.request.id,
                "action": recommendation.action.value,
                "target": recommendation.target,
                "risk_tier": recommendation.risk_tier.value,
                "rationale": recommendation.rationale,
            }
            if outcome.awaiting_approval:
                pending.append(entry)
            else:
                entry["status"] = outcome.result.status.value if outcome.result else "unknown"
                executed.append(entry)

        detail = f"executed={len(executed)} awaiting_approval={len(pending)}"
        return {
            "response": {"executed": executed, "pending_approval": pending},
            "__detail__": detail,
        }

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


def _authoritative(value: Any) -> bool:
    """Whether a detector result rests on a fully mapped input."""
    if value is None:
        return False
    flag = getattr(value, "is_authoritative", None)
    if isinstance(flag, bool):
        return flag
    status = value.get("mapping_status") if isinstance(value, dict) else getattr(value, "mapping_status", None)
    return status in (None, "mapped")


def _describe(value: Any, label: str) -> str:
    for attribute in ("label", "verdict", "prediction"):
        if (found := getattr(value, attribute, None)) is not None:
            confidence = getattr(value, "confidence", None)
            return f"{attribute}={found}" + (f" confidence={confidence}" if confidence is not None else "")
    return label
