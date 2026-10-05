"""Assemble a runnable investigation pipeline from real components.

The orchestration graph (:mod:`src.orchestration.graph`) and its nodes are
deliberately collaborator-agnostic: every layer is injected, and any layer that
cannot be built is simply left out.  This module is the one place that wires the
concrete components together -- detector, triager, hallucination guard, report
generator and (when images are supplied) forensics -- into an
:class:`InvestigationRunner` an operator can actually call.

It is intentionally defensive.  A fresh checkout has no trained model weights, a
laptop may have no Ollama running, and most hosts have no Volatility binary.
Each of those is caught and recorded as an unavailable component rather than
raising, because the graph produces a useful partial investigation from whatever
it does have.  :func:`build_investigation_runner` returns the runner together
with a manifest of what was wired and what was skipped, so the caller can tell
the operator exactly which layers are live.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.orchestration.graph import InvestigationRunner, build_graph
from src.orchestration.nodes import InvestigationNodes

logger = logging.getLogger(__name__)


@dataclass
class PipelineComponents:
    """What the factory managed to wire, and why anything is missing."""

    nodes: InvestigationNodes
    available: dict[str, bool] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        parts = [f"{name}={'on' if ok else 'off'}" for name, ok in self.available.items()]
        line = "pipeline: " + " ".join(parts)
        if self.notes:
            line += "\n  " + "\n  ".join(self.notes)
        return line


def _build_settings() -> Any:
    from src.config.settings import get_settings

    return get_settings()


def _build_detector(models_dir: str, note: list[str]) -> Any:
    """Load the LSTM detector (the alert-driven model); None if unavailable."""
    try:
        from src.detection.lstm_detector import LSTMDetector

        detector = LSTMDetector(model_dir=str(Path(models_dir) / "lstm"))
        return detector
    except FileNotFoundError as exc:
        note.append(f"detector: LSTM weights not found ({exc}); detection disabled")
    except Exception as exc:  # pragma: no cover - defensive
        note.append(f"detector: could not load LSTM ({type(exc).__name__}: {exc})")
    return None


# Chain-of-thought triage over a large prompt (alert + correlation + Stage 0
# detection evidence) on CPU-only Ollama routinely takes longer than the API's
# default 60s per-request timeout. Use a generous floor for the pipeline so a
# slow-but-healthy local model is not mistaken for a dead one. Override with
# LLM_REQUEST_TIMEOUT if you set it higher.
PIPELINE_LLM_TIMEOUT_FLOOR = 300.0


def _build_llm_client(settings: Any) -> Any:
    from src.reasoning.llm_client import LLMClient

    timeout = max(float(settings.llm_request_timeout), PIPELINE_LLM_TIMEOUT_FLOOR)
    return LLMClient(
        host=settings.ollama_host,
        timeout=timeout,
        max_retries=settings.llm_max_retries,
        retry_backoff_seconds=settings.llm_retry_backoff_seconds,
    )


def build_investigation_runner(
    settings: Any = None,
    *,
    alert_db: str = "sqlite:///alerts.db",
    conflict_db: str = "sqlite:///conflicts.db",
    enable_guard: bool = True,
    enable_llm: bool = True,
    enable_explainer: bool = False,
) -> tuple[InvestigationRunner, PipelineComponents]:
    """Wire the full pipeline and return ``(runner, components)``.

    ``enable_llm`` False builds a detector-only pipeline (useful for offline
    tests and for hosts with no Ollama).  ``enable_guard`` False triages without
    cross-checking the verdict against the detector.  ``enable_explainer`` True
    makes detection compute SHAP/LIME feature attributions (slow on CPU) and
    feed them into the LLM triage prompt.  The graph runs in-memory (one-shot);
    durable checkpointing is a separate concern the caller can add via
    :func:`src.orchestration.graph.sqlite_checkpointer`.
    """
    settings = settings or _build_settings()
    available: dict[str, bool] = {}
    notes: list[str] = []

    # --- alert store + correlation context ------------------------------- #
    alert_store = None
    context_window = None
    try:
        from src.reasoning.context_window import ContextWindow
        from src.wazuh.storage import AlertStore

        alert_store = AlertStore(dsn=alert_db)
        context_window = ContextWindow(alert_store)
    except Exception as exc:  # pragma: no cover - defensive
        notes.append(f"alert_store: {type(exc).__name__}: {exc}")
    available["alert_store"] = alert_store is not None

    # --- detection ------------------------------------------------------- #
    detector = _build_detector(settings.models_dir, notes)
    available["detector"] = detector is not None

    # --- reasoning (triage) + hallucination guard ----------------------- #
    triager = None
    guard = None
    if enable_llm:
        try:
            from src.reasoning.triage import AlertTriager

            llm_client = _build_llm_client(settings)
            triager = AlertTriager(llm_client, settings.llm_primary_model)

            if enable_guard:
                from src.reasoning.conflict_store import ConflictStore
                from src.reasoning.hallucination_guard import HallucinationGuard

                guard = HallucinationGuard(
                    llm_client,
                    settings.llm_secondary_validator_model,
                    store=ConflictStore(dsn=conflict_db),
                    secondary_validation_enabled=settings.llm_secondary_validation_enabled,
                    secondary_timeout=settings.llm_secondary_validation_timeout,
                )
        except Exception as exc:  # pragma: no cover - defensive
            notes.append(f"reasoning: {type(exc).__name__}: {exc}")
    else:
        notes.append("reasoning: disabled by caller (enable_llm=False)")
    available["triager"] = triager is not None
    # The guard only cross-checks when there is also a detector to check against.
    available["guard"] = guard is not None and detector is not None
    if guard is not None and detector is None:
        notes.append("guard: built but inert (no detector to cross-check verdicts against)")

    # --- forensics (only used when an image is supplied) ----------------- #
    forensics_client = None
    disk_client = None
    try:
        from src.forensics.client import ForensicsClient
        from src.forensics.disk import DiskForensicsClient

        forensics_client = ForensicsClient(volatility_bin=settings.volatility3_bin)
        disk_client = DiskForensicsClient()
    except Exception as exc:  # pragma: no cover - defensive
        notes.append(f"forensics: {type(exc).__name__}: {exc}")
    available["forensics"] = forensics_client is not None or disk_client is not None

    # --- reporting ------------------------------------------------------- #
    report_generator = None
    try:
        from src.forensics.report import ReportGenerator

        # No LLM client here on purpose: the report is assembled deterministically
        # from the timeline and evidence, so it is reproducible and never blocks
        # on an unreachable model.
        report_generator = ReportGenerator(llm_client=None, model=settings.llm_primary_model)
    except Exception as exc:  # pragma: no cover - defensive
        notes.append(f"reporting: {type(exc).__name__}: {exc}")
    available["report"] = report_generator is not None

    nodes = InvestigationNodes(
        alert_store=alert_store,
        context_window=context_window,
        detector=detector,
        explainer=None,
        triager=triager,
        guard=guard,
        forensics_client=forensics_client,
        disk_client=disk_client,
        report_generator=report_generator,
        detect_explain=enable_explainer,
    )
    available["explainer"] = enable_explainer and detector is not None

    app = build_graph(nodes)
    runner = InvestigationRunner(app)
    components = PipelineComponents(nodes=nodes, available=available, notes=notes)
    logger.info(components.summary())
    return runner, components
