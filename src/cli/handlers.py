"""Chat handlers backed by the real investigation pipeline.

:mod:`src.cli.repl` ships honest placeholder handlers so the REPL is explorable
with nothing wired.  This module provides the live versions: they build the
pipeline via :func:`src.orchestration.factory.build_investigation_runner` and
run an alert through ``ingest -> detect -> reason -> [forensics] -> report`` when
the analyst types ``investigate alert-123`` or ``run forensics on <image>``.

The runner and alert store are built once, lazily, and cached on the handler
set, so the first investigation pays the model-load cost and later ones do not.
"""

from __future__ import annotations

import logging
from typing import Any

from src.cli.intents import Intent, IntentMatch
from src.cli.session import Conversation

logger = logging.getLogger(__name__)


class PipelineHandlers:
    """Live chat handlers that drive the investigation pipeline."""

    def __init__(self, *, settings: Any = None, alert_db: str = "sqlite:///alerts.db") -> None:
        self.settings = settings
        self.alert_db = alert_db
        self._runner: Any = None
        self._components: Any = None
        self._alert_store: Any = None
        self._last_state: dict[str, Any] | None = None

    # --- lazy wiring ------------------------------------------------------ #

    def _ensure_pipeline(self) -> None:
        if self._runner is not None:
            return
        from src.orchestration.factory import build_investigation_runner

        self._runner, self._components = build_investigation_runner(
            settings=self.settings, alert_db=self.alert_db
        )

    def _ensure_store(self) -> None:
        if self._alert_store is not None:
            return
        from src.wazuh.storage import AlertStore

        self._alert_store = AlertStore(dsn=self.alert_db)

    def _load_alert(self, alert_id: str) -> Any:
        from src.models.alert import Alert

        self._ensure_store()
        record = self._alert_store.get(alert_id)
        if record is None:
            return None
        return Alert.model_validate(record.payload)

    def _investigate(self, alert_id: str | None, image_path: str | None) -> Any:
        """Run the pipeline for an alert id (and/or forensic image)."""
        from src.orchestration.run import investigate_alert

        if alert_id is None:
            return None
        alert = self._load_alert(alert_id)
        if alert is None:
            return "no_such_alert"

        memory_image = image_path if image_path and image_path.lower().endswith((".raw", ".mem", ".lime", ".dmp")) else None
        disk_image = image_path if image_path and not memory_image else None

        state, _components = investigate_alert(
            alert,
            memory_image_path=memory_image,
            disk_image_path=disk_image,
            settings=self.settings,
        )
        self._last_state = state
        return state

    # --- handlers --------------------------------------------------------- #

    def investigate(self, match: IntentMatch, _: Conversation) -> str:
        alert_id = match.entities.get("alert_id")
        path = match.entities.get("path")

        if alert_id is None and path is None:
            return (
                "Tell me what to investigate, for example 'investigate alert-001' "
                "or 'run forensics on /evidence/lab.E01'."
            )
        if alert_id is None:
            return (
                f"I can run forensics on {path}, but I need an alert to attach it to. "
                "Try 'investigate alert-001 with /evidence/lab.E01'."
            )

        self._ensure_pipeline()
        result = self._investigate(alert_id, path)
        if result == "no_such_alert":
            return f"No alert {alert_id} is in the store. Ingest it first, then investigate."

        from src.orchestration.run import summarise

        return summarise(result, self._components)

    def explain(self, match: IntentMatch, _: Conversation) -> str:
        alert_id = match.entities.get("alert_id")
        if alert_id is None:
            return "Which alert should I explain? Try 'why was alert-001 flagged?'."

        self._ensure_pipeline()
        result = self._investigate(alert_id, None)
        if result == "no_such_alert":
            return f"No alert {alert_id} is in the store."

        triage = result.get("triage") if isinstance(result, dict) else None
        classification = result.get("classification") if isinstance(result, dict) else None
        lines = [f"Why {alert_id} was handled this way:"]
        if isinstance(classification, dict):
            lines.append(
                f"  detector: {classification.get('predicted_class')} "
                f"(confidence {classification.get('confidence')})"
            )
        if isinstance(triage, dict):
            lines.append(f"  verdict: {triage.get('verdict')} (confidence {triage.get('confidence')})")
            for step in (triage.get("reasoning_steps") or [])[:6]:
                lines.append(f"    - {step}")
        else:
            lines.append("  the reasoning layer did not produce a verdict (is Ollama running?).")
        return "\n".join(lines)

    def listing(self, match: IntentMatch, _: Conversation) -> str:
        self._ensure_store()
        try:
            count = self._alert_store.count()
        except Exception as exc:  # pragma: no cover - defensive
            return f"Could not read the alert store: {type(exc).__name__}: {exc}"
        return f"The alert store holds {count} alert(s). Ask 'investigate alert-<id>' to run one."

    def summarise(self, match: IntentMatch, _: Conversation) -> str:
        if not self._last_state:
            return "No investigation has run yet this session. Try 'investigate alert-001' first."
        report = self._last_state.get("report")
        if not isinstance(report, dict):
            return "The last investigation produced no report."
        return (
            f"Report {report.get('report_id')} for alert {report.get('alert_id')}: "
            f"{len(report.get('iocs') or [])} IOC(s), "
            f"{len(report.get('timeline') or [])} timeline event(s), "
            f"confidence {report.get('confidence_score')}.\n"
            f"Summary: {report.get('exec_summary') or '(none)'}"
        )

    def as_dict(self) -> dict[Intent, Any]:
        return {
            Intent.RUN_FORENSICS: self.investigate,
            Intent.EXPLAIN_ALERT: self.explain,
            Intent.LIST_ALERTS: self.listing,
            Intent.SUMMARISE_REPORT: self.summarise,
        }


def build_pipeline_handlers(*, settings: Any = None, alert_db: str = "sqlite:///alerts.db") -> dict[Intent, Any]:
    """Build the live handler set for :class:`src.cli.repl.ChatREPL`."""
    return PipelineHandlers(settings=settings, alert_db=alert_db).as_dict()
