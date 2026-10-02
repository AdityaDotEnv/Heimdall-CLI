#!/usr/bin/env python3
"""Heimdall-CLI Agent — E2E pipeline entry point.

Poll loop:
    AlertFileReader  →  AlertStore (dedup)  →  InvestigationRunner
                                                  ingest → detect → explain
                                                         → reason → [forensics]
                                                         → report
                                                  ↓
                                              terminal render (Rich)

Everything is optional-dependency-safe:
    - No trained ML model? detect/explain nodes are skipped.
    - No Ollama?          reason node is skipped.
    - No forensic image?  forensics node is skipped.
    - No Postgres DSN?    falls back to SQLite alerts.db.

Configure via .env (see .env.example).
"""

from __future__ import annotations

import logging
import os
import sys
import time

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

def _banner(env: str, wazuh_url: str, ollama_url: str, inference_url: str) -> None:
    console.print()
    console.rule("[bold cyan]Heimdall-CLI Agent[/bold cyan]")
    console.print(f"  [dim]Environment :[/dim]  [bold]{env}[/bold]")
    console.print(f"  [dim]Wazuh API   :[/dim]  {wazuh_url}")
    console.print(f"  [dim]Ollama      :[/dim]  {ollama_url}")
    console.print(f"  [dim]Inference   :[/dim]  {inference_url}")
    console.rule()
    console.print()


# ---------------------------------------------------------------------------
# Render helpers
# ---------------------------------------------------------------------------

def _render_report(state: dict, alert_id: str) -> None:
    """Print a summary of the completed investigation to the terminal."""
    timings = state.get("timings", [])
    errors = state.get("errors", [])
    skipped_nodes = state.get("skipped", [])
    report = state.get("report")
    triage = state.get("triage")

    total_ms = sum(t.get("duration_ms", 0) for t in timings)

    lines = Text()

    # Triage verdict
    if triage:
        verdict = triage.get("verdict", "unknown")
        confidence = triage.get("confidence", 0.0)
        color = "bright_red" if verdict == "escalate" else "yellow" if verdict == "monitor" else "green"
        lines.append("Verdict : ", style="dim")
        lines.append(f"{verdict.upper()}", style=f"bold {color}")
        lines.append(f"  (confidence {confidence:.0%})\n", style="dim")
        
    if state.get("conflict"):
        status = state["conflict"].get("status", "unknown").upper()
        hallucinated = bool(state["conflict"].get("hallucinated_iocs", []))
        if status == "CONFLICT":
            color = "bright_yellow"
        elif hallucinated:
            color = "bright_magenta"
            status = "HALLUCINATED IOCS"
        else:
            color = "bright_green"
        lines.append("Guard   : ", style="dim")
        lines.append(f"[{status}]\n", style=f"bold {color}")

    # Report summary
    if report:
        iocs = report.get("iocs", [])
        events = report.get("timeline", [])
        confidence = report.get("confidence_score", 0.0)
        lines.append("Report  : ", style="dim")
        lines.append(
            f"{len(events)} timeline events, {len(iocs)} IOCs, confidence {confidence:.0%}\n",
            style="white",
        )
        summary = report.get("executive_summary")
        if summary:
            lines.append("\nSummary : ", style="dim")
            lines.append(f"{summary}\n", style="white")

    # Skipped / errors
    if skipped_nodes:
        lines.append("\nSkipped : ", style="dim")
        lines.append(", ".join(s.split(":")[0] for s in skipped_nodes) + "\n", style="dim yellow")
    if errors:
        lines.append("Errors  : ", style="dim")
        lines.append(", ".join(errors) + "\n", style="dim red")

    lines.append(f"\nTotal   : {total_ms / 1000:.2f}s across {len(timings)} nodes\n", style="dim")

    verdict_str = triage.get("verdict", "unknown").upper() if triage else "NO VERDICT"
    border = "bright_red" if verdict_str == "ESCALATE" else "yellow" if verdict_str == "MONITOR" else "bright_green"
    panel = Panel(
        lines,
        title=f"[bold {border}]{verdict_str}[/bold {border}] — alert [bold]{alert_id}[/bold]",
        border_style=border,
        expand=False,
    )
    console.print(panel)


# ---------------------------------------------------------------------------
# Pipeline bootstrap
# ---------------------------------------------------------------------------

def _build_nodes(settings):  # type: ignore[no-untyped-def]
    from src.orchestration.nodes import InvestigationNodes

    log = logging.getLogger(__name__)

    triager = None
    try:
        from src.reasoning.llm_client import LLMClient
        from src.reasoning.triage import AlertTriager
        llm = LLMClient(
            host=settings.ollama_host,
            timeout=settings.llm_request_timeout,
            max_retries=settings.llm_max_retries,
        )
        triager = AlertTriager(llm_client=llm, model=settings.llm_primary_model)
        log.info("LLM triager ready (model=%s)", settings.llm_primary_model)
    except Exception as exc:
        log.warning("LLM triager unavailable: %s", exc)

    detector = None
    try:
        from src.detection.lstm_detector import LSTMDetector
        detector = LSTMDetector(model_dir=settings.models_dir)
        log.info("LSTM detector loaded from %s", settings.models_dir)
    except Exception as exc:
        log.warning("ML detector unavailable: %s", exc)

    report_generator = None
    try:
        from src.forensics.report import ReportGenerator
        report_generator = ReportGenerator()
        log.info("Report generator ready")
    except Exception as exc:
        log.warning("Report generator unavailable: %s", exc)

    hallucination_guard = None
    if triager is not None:
        try:
            from src.reasoning.hallucination_guard import HallucinationGuard
            from src.reasoning.conflict_store import ConflictStore
            store = ConflictStore(dsn=settings.conflict_log_dsn) if settings.conflict_log_dsn else ConflictStore()
            hallucination_guard = HallucinationGuard(
                llm_client=llm,
                secondary_model=settings.llm_secondary_validator_model,
                store=store,
                secondary_validation_enabled=settings.llm_secondary_validation_enabled,
            )
            log.info("Hallucination guard ready")
        except Exception as exc:
            log.warning("Hallucination guard unavailable: %s", exc)

    return InvestigationNodes(
        triager=triager,
        detector=detector,
        report_generator=report_generator,
        hallucination_guard=hallucination_guard,
    )


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

POLL_INTERVAL_SECONDS = 10


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    log = logging.getLogger(__name__)

    try:
        from src.config.settings import get_settings
        settings = get_settings()
    except Exception as exc:
        console.print(f"[bold red]Failed to load settings:[/bold red] {exc}")
        sys.exit(1)

    _banner(
        env=settings.agent_env,
        wazuh_url=settings.wazuh_api_url,
        ollama_url=settings.ollama_host,
        inference_url=os.environ.get("INFERENCE_SERVER_URL", "http://127.0.0.1:8000"),
    )

    console.print("[dim]Initializing pipeline components…[/dim]")

    nodes = _build_nodes(settings)

    from src.wazuh.storage import AlertStore
    alert_store = AlertStore(dsn=settings.postgres_dsn or "sqlite:///alerts.db")

    from src.wazuh.client import AlertFileReader
    reader: AlertFileReader | None = None
    if settings.wazuh_alerts_json_path:
        reader = AlertFileReader(settings.wazuh_alerts_json_path)
    else:
        log.warning("WAZUH_ALERTS_JSON_PATH not set — alert file reader disabled")

    from src.orchestration.graph import build_graph, sqlite_checkpointer, InvestigationRunner

    console.print(
        "[bold green]Agent ready.[/bold green] "
        f"Polling every {POLL_INTERVAL_SECONDS}s. Press Ctrl+C to exit.\n"
    )

    processed: set[str] = set()

    db_path = os.environ.get("CHECKPOINT_DB_PATH", "/tmp/investigations.db")
    with sqlite_checkpointer(db_path) as checkpointer:
        app = build_graph(nodes, checkpointer=checkpointer)
        runner = InvestigationRunner(app)

        try:
            while True:
                if reader is not None:
                    try:
                        raw = reader.read_new_alerts()
                        if raw:
                            inserted = alert_store.save_all(raw)
                            if inserted:
                                log.info("Ingested %d new alert(s)", inserted)
                    except Exception as exc:
                        log.warning("Alert ingestion error: %s", exc)
                        raw = []
                else:
                    raw = []

                for alert in raw:
                    if alert.id in processed:
                        continue
                    processed.add(alert.id)

                    console.print(
                        f"[cyan]▶ Investigating[/cyan] alert [bold]{alert.id}[/bold] "
                        f"[dim]({alert.severity.value}"
                        + (f", {alert.rule_description}" if alert.rule_description else "")
                        + ")[/dim]"
                    )

                    try:
                        state = runner.run(alert, investigation_id=f"inv-{alert.id}")
                        _render_report(state, alert.id)
                    except Exception as exc:
                        log.error("Investigation failed for alert %s: %s", alert.id, exc)
                        console.print(f"[red]Investigation error:[/red] {exc}")

                time.sleep(POLL_INTERVAL_SECONDS)

        except KeyboardInterrupt:
            console.print("\n[dim]Shutdown signal received. Exiting…[/dim]")
            sys.exit(0)


if __name__ == "__main__":
    main()
