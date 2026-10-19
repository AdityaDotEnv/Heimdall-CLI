"""The four investigation roles: Detection, Analysis, Forensics, Reporting.

Each agent owns one responsibility and one decision.  They are the domain
layer: :mod:`src.orchestration.nodes` wraps them for LangGraph, handling state
plumbing and latency recording, but the work itself lives here so there is
exactly one definition of what "run detection" means.

The agents are deliberately plain objects rather than LLM-driven actors.  Three
of the four responsibilities -- run the classifier, run forensics, assemble the
report -- are deterministic, and the fourth already delegates its reasoning to
the LLM inside :class:`~src.reasoning.triage.AlertTriager`.  Letting a model
decide whether forensics runs would replace a testable rule with a
non-reproducible one, and an investigation has to be explainable after the
fact.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from src.models.alert import Alert
from src.models.disk_forensics import DiskForensicResult
from src.models.forensic_report import ForensicReport, TimelineEvent
from src.models.threat_classification import ThreatClassification
from src.models.triage_result import TriageResult, TriageVerdict

logger = logging.getLogger(__name__)

# The acceptance criteria call the analysis output an "LLM verdict". This
# codebase already models exactly that as TriageResult -- carrying a
# TriageVerdict, its confidence and the chain-of-thought steps -- so the name
# is bound to the existing type rather than a second, near-identical model
# being introduced alongside it.
LLMVerdict = TriageResult

DEFAULT_VOLATILITY_PLUGINS = ("pslist", "netscan", "malfind", "modscan")


class AgentError(RuntimeError):
    """Raised when an agent cannot complete its responsibility."""


class Notifier(Protocol):
    """Anything that can tell an analyst a report is ready."""

    def __call__(self, report: ForensicReport) -> None: ...


def log_notifier(report: ForensicReport) -> None:
    """Default notification: record it in the log.

    Deliberately not email or chat. Notifying a real analyst is a deployment
    decision, and a default that silently tried to reach the outside world
    would be wrong for a system whose premise is that nothing leaves the
    network.
    """
    logger.info(
        "forensic report ready report_id=%s alert_id=%s confidence=%.2f iocs=%d events=%d",
        report.report_id,
        report.alert_id,
        report.confidence_score,
        len(report.iocs),
        len(report.timeline),
    )


class DetectionAgent:
    """Runs the CNN/LSTM detection layer over an alert.

    Responsibility: turn raw alert data into a detection result.
    It owns no verdict about what to do next -- that belongs to Analysis.

    Uses :class:`~src.detection.service.DetectionService` for buffered
    LSTM inference and stateless CNN inference.  Never calls
    ``predict_from_alerts()`` directly — the service handles sequence
    accumulation.
    """

    name = "detection"

    def __init__(
        self,
        detector: Any = None,
        explainer: Any = None,
        *,
        detection_service: Any | None = None,
    ) -> None:
        self.detector = detector
        self.explainer = explainer
        self.detection_service = detection_service

    @property
    def available(self) -> bool:
        """False when no detection capability is configured."""
        if self.detection_service is not None:
            return self.detection_service.available
        return self.detector is not None

    def run(self, alert: Alert, *, explain: bool = True) -> Any | None:
        """Run detection on a single alert, returning a DetectionResult or
        ThreatClassification (legacy fallback).

        When a :class:`DetectionService` is configured, returns a
        :class:`~src.detection.service.DetectionResult` with independent
        CNN/LSTM results and buffer status.

        Falls back to the legacy ``predict_from_alerts`` path when no
        service is configured (backwards compatibility).
        """
        if not self.available:
            logger.debug("detection agent has no detector configured; skipping")
            return None

        # --- New path: DetectionService (buffered, dual-model) ---
        if self.detection_service is not None:
            try:
                return self.detection_service.ingest_alert(alert, explain=explain)
            except Exception as exc:
                logger.warning("detection service failed: %s", exc)
                return None

        # --- Legacy fallback: raw detector ---
        try:
            classification = self.detector.predict_from_alerts([alert], explain=explain)
        except ValueError as exc:
            logger.warning("detection skipped: %s", exc)
            return None

        return classification


class AnalysisAgent:
    """Runs chain-of-thought LLM reasoning and returns the verdict.

    Responsibility: decide whether a SOC analyst should care about this alert,
    and say why. The reasoning steps it returns are what make the verdict
    auditable.
    """

    name = "analysis"

    def __init__(self, triager: Any = None, context_window: Any = None) -> None:
        self.triager = triager
        self.context_window = context_window

    @property
    def available(self) -> bool:
        return self.triager is not None

    def run(
        self, 
        alert: Alert, 
        classification: ThreatClassification | None = None,
        explanation: dict | None = None
    ) -> LLMVerdict | None:
        """Produce a triage verdict, or None when no triager is configured.

        A failure inside the LLM is raised as :class:`AgentError` rather than
        swallowed: the caller has to be able to tell "the model said benign"
        apart from "the model never answered", because those route differently.
        """
        if not self.available:
            logger.debug("analysis agent has no triager configured; skipping")
            return None

        if self.context_window is not None:
            context = self.context_window.build(alert)
        else:
            from src.reasoning.context_window import CorrelationContext
            context = CorrelationContext(
                alert_id=alert.id,
                related_alerts=[],
                summary_text="",
                token_estimate=0,
                truncated=False,
            )
        try:
            return self.triager.triage(alert, context, explanation=explanation)
        except Exception as exc:
            raise AgentError(f"triage failed for alert {alert.id}: {exc}") from exc


class ForensicsAgent:
    """Conditionally runs memory and disk forensics.

    Responsibility: decide whether deep forensics is warranted, and gather the
    evidence if so. The decision rule is shared with the LangGraph conditional
    edge so the two can never disagree about what "confidently benign" means.
    """

    name = "forensics"

    def __init__(
        self,
        forensics_client: Any = None,
        disk_client: Any = None,
        volatility_plugins: Sequence[str] = DEFAULT_VOLATILITY_PLUGINS,
        benign_skip_confidence: float | None = None,
    ) -> None:
        self.forensics_client = forensics_client
        self.disk_client = disk_client
        self.volatility_plugins = tuple(volatility_plugins)
        self.benign_skip_confidence = benign_skip_confidence

    @property
    def available(self) -> bool:
        return self.forensics_client is not None or self.disk_client is not None

    def should_investigate(self, verdict: LLMVerdict | None) -> bool:
        """Whether the verdict justifies the cost of parsing an image.

        Returns True for anything that is not an explicit, high-confidence
        benign call -- including a missing verdict. The absence of an opinion
        is not an opinion that the alert is harmless.
        """
        from src.orchestration.graph import BENIGN_SKIP_CONFIDENCE, route_after_reason

        threshold = self.benign_skip_confidence
        if threshold is None:
            threshold = BENIGN_SKIP_CONFIDENCE
        triage = verdict.model_dump(mode="json") if verdict is not None else None
        return route_after_reason({"triage": triage}, threshold) == "forensics"

    def run(
        self,
        memory_image_path: str | None = None,
        disk_image_path: str | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        """Gather evidence, returning ``(evidence, problems)``.

        Problems are returned rather than raised so one unreadable image or one
        failing plugin does not cost the caller the evidence recovered from the
        others.  Each Volatility plugin is executed independently: a crash in
        ``malfind`` does not discard the ``pslist``, ``netscan`` and ``modscan``
        results already collected.
        """
        evidence: dict[str, Any] = {}
        problems: list[str] = []

        if memory_image_path and self.forensics_client is not None:
            plugin_results: dict[str, Any] = {}
            plugins_run: list[str] = []
            for plugin in self.volatility_plugins:
                try:
                    plugin_results[plugin] = self.forensics_client.run_plugin(
                        memory_image_path, plugin
                    )
                    plugins_run.append(plugin)
                except Exception as exc:
                    problems.append(f"memory: {type(exc).__name__}: {exc}")
            if plugin_results:
                evidence["volatility"] = plugin_results
                evidence["volatility_plugins_run"] = plugins_run

        if disk_image_path and self.disk_client is not None:
            try:
                result = self.disk_client.analyze(disk_image_path)
                evidence["disk"] = result.model_dump(mode="json") if hasattr(result, "model_dump") else _asdict(result)
            except Exception as exc:
                problems.append(f"disk: {type(exc).__name__}: {exc}")

        return evidence, problems


class ReportingAgent:
    """Assembles the final ForensicReport and notifies the analyst.

    Responsibility: turn scattered evidence into one artefact a human can act
    on, and make sure somebody is told it exists.
    """

    name = "reporting"

    def __init__(self, report_generator: Any = None, notifier: Notifier | None = None) -> None:
        self.report_generator = report_generator
        self.notifier = notifier or log_notifier

    @property
    def available(self) -> bool:
        return self.report_generator is not None

    def build_timeline(self, alert: Alert, evidence: dict[str, Any] | None) -> list[TimelineEvent]:
        """Merge whatever evidence exists into one chronological timeline."""
        from src.forensics.timeline import build_timeline

        evidence = evidence or {}
        disk_payload = evidence.get("disk")
        return build_timeline(
            volatility=evidence.get("volatility"),
            disk=DiskForensicResult(**disk_payload) if disk_payload else None,
            alerts=[alert],
        )

    def run(
        self,
        alert: Alert,
        evidence: dict[str, Any] | None = None,
        *,
        memory_image_path: str | None = None,
        disk_image_path: str | None = None,
        notify: bool = True,
    ) -> ForensicReport | None:
        """Assemble the report and notify, returning None when unconfigured."""
        if not self.available:
            logger.debug("reporting agent has no generator configured; skipping")
            return None

        evidence = evidence or {}
        timeline = self.build_timeline(alert, evidence)
        report = self.report_generator.generate(
            alert,
            timeline,
            llm_summary=None,
            memory_image_path=memory_image_path,
            disk_image_path=disk_image_path,
            volatility_plugins_run=evidence.get("volatility_plugins_run", []),
        )

        if notify:
            try:
                self.notifier(report)
            except Exception as exc:
                # A failed notification must not discard a finished report.
                logger.warning("analyst notification failed: %s", exc)
        return report


class InvestigationCrew:
    """The four agents working one alert end to end.

    This is the crew-style entry point: it runs the roles in order and applies
    the conditional rule between Analysis and Forensics. The LangGraph graph in
    :mod:`src.orchestration.graph` does the same thing with checkpointing and
    per-node latency on top; both share these agents, so a change to a
    responsibility lands in both paths at once.
    """

    def __init__(
        self,
        detection: DetectionAgent | None = None,
        analysis: AnalysisAgent | None = None,
        forensics: ForensicsAgent | None = None,
        reporting: ReportingAgent | None = None,
    ) -> None:
        self.detection = detection or DetectionAgent()
        self.analysis = analysis or AnalysisAgent()
        self.forensics = forensics or ForensicsAgent()
        self.reporting = reporting or ReportingAgent()

    @property
    def agents(self) -> tuple[Any, ...]:
        return (self.detection, self.analysis, self.forensics, self.reporting)

    def investigate(
        self,
        alert: Alert,
        *,
        memory_image_path: str | None = None,
        disk_image_path: str | None = None,
    ) -> dict[str, Any]:
        """Run all four roles over one alert and return what each produced."""
        outcome: dict[str, Any] = {
            "alert_id": alert.id,
            "classification": None,
            "verdict": None,
            "evidence": {},
            "report": None,
            "forensics_skipped": False,
            "problems": [],
        }

        outcome["classification"] = self.detection.run(alert)

        try:
            outcome["verdict"] = self.analysis.run(alert, outcome["classification"])
        except AgentError as exc:
            outcome["problems"].append(str(exc))

        if self.forensics.should_investigate(outcome["verdict"]):
            evidence, problems = self.forensics.run(memory_image_path, disk_image_path)
            outcome["evidence"] = evidence
            outcome["problems"].extend(problems)
        else:
            outcome["forensics_skipped"] = True

        outcome["report"] = self.reporting.run(
            alert,
            outcome["evidence"],
            memory_image_path=memory_image_path,
            disk_image_path=disk_image_path,
        )
        return outcome


def _asdict(value: Any) -> Any:
    from dataclasses import asdict, is_dataclass

    return asdict(value) if is_dataclass(value) else value
