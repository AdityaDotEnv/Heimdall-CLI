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

def _build_nodes(settings, alert_store):  # type: ignore[no-untyped-def]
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
            
    context_window = None
    try:
        from src.reasoning.context_window import ContextWindow
        context_window = ContextWindow(store=alert_store)
        log.info("Context window ready")
    except Exception as exc:
        log.warning("Context window unavailable: %s", exc)

    return InvestigationNodes(
        alert_store=alert_store,
        context_window=context_window,
        triager=triager,
        detector=detector,
        report_generator=report_generator,
        hallucination_guard=hallucination_guard,
    )


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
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

    if settings.agent_port:
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        
        class HealthHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/health':
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/plain')
                    self.end_headers()
                    self.wfile.write(b"OK\n")
                else:
                    self.send_response(404)
                    self.end_headers()
                    
            def log_message(self, format, *args):
                pass
                
        def start_health_server():
            try:
                server = HTTPServer((settings.agent_host, settings.agent_port), HealthHandler)
                server.serve_forever()
            except Exception as e:
                log.warning("Health server failed to start on %s:%s - %s", settings.agent_host, settings.agent_port, e)
                
        threading.Thread(target=start_health_server, daemon=True, name="HealthServer").start()
        log.info("Health server listening on %s:%s/health", settings.agent_host, settings.agent_port)

    _banner(
        env=settings.agent_env,
        wazuh_url=settings.wazuh_api_url,
        ollama_url=settings.ollama_host,
        inference_url=settings.inference_server_url,
    )

    console.print("[dim]Initializing pipeline components…[/dim]")

    from src.wazuh.storage import AlertStore
    alert_store = AlertStore(dsn=settings.postgres_dsn or "sqlite:///alerts.db")
    
    nodes = _build_nodes(settings, alert_store)

    from src.wazuh.client import AlertFileReader
    reader: AlertFileReader | None = None
    if settings.wazuh_alerts_json_path:
        reader = AlertFileReader(settings.wazuh_alerts_json_path)
    else:
        log.warning("WAZUH_ALERTS_JSON_PATH not set — alert file reader disabled")

    from src.orchestration.graph import build_graph, sqlite_checkpointer, InvestigationRunner

    console.print(
        "[bold green]Agent ready.[/bold green] "
        "Type [cyan]help[/cyan] for commands or [cyan]quit[/cyan] to exit.\n"
    )

    try:
        import readline
        import atexit
        histfile = os.path.join(os.path.expanduser("~"), ".heimdall_history")
        try:
            readline.read_history_file(histfile)
        except FileNotFoundError:
            pass
        atexit.register(readline.write_history_file, histfile)
    except ImportError:
        pass

    from rich.prompt import Prompt
    from src.models.alert import Alert

    db_path = os.environ.get("CHECKPOINT_DB_PATH", "/tmp/investigations.db")
    with sqlite_checkpointer(db_path) as checkpointer:
        app = build_graph(nodes, checkpointer=checkpointer)
        runner = InvestigationRunner(app)

        try:
            while True:
                cmd_line = Prompt.ask("[bold blue]heimdall>[/bold blue]").strip()
                if not cmd_line:
                    continue
                
                parts = cmd_line.split()
                cmd = parts[0].lower()
                
                if cmd in ("quit", "exit"):
                    break
                
                elif cmd == "help":
                    console.print("[bold]Available commands:[/bold]")
                    console.print("  [cyan]help[/cyan]                  - Show this help message")
                    console.print("  [cyan]status[/cyan]                - Show agent status")
                    console.print("  [cyan]ingest <file|mock>[/cyan]    - Ingest alerts from a file or generate mocks")
                    console.print("  [cyan]investigate <alert_id>[/cyan] - Run the investigation graph for a specific alert")
                    console.print("  [cyan]quit[/cyan]                  - Exit the agent")
                
                elif cmd == "status":
                    console.print("[bold]Agent Status:[/bold]")
                    console.print(f"  Ollama: {settings.ollama_host}")
                    console.print(f"  Wazuh URL: {settings.wazuh_api_url}")
                    console.print(f"  Alerts in DB: {alert_store.count()}")
                
                elif cmd == "ingest":
                    if len(parts) < 2:
                        console.print("[red]Usage: ingest <file|mock>[/red]")
                        continue
                    source = parts[1]
                    if source == "mock":
                        from src.models.alert import Severity
                        from datetime import datetime, timezone
                        import uuid
                        alert = Alert(
                            id=str(uuid.uuid4()),
                            ts=datetime.now(timezone.utc),
                            severity=Severity.HIGH,
                            rule_id="1000",
                            rule_description="Mock Interactive Alert",
                            source_ip="192.168.1.100"
                        )
                        alert_store.save_all([alert])
                        console.print(f"[green]Ingested mock alert {alert.id}[/green]")
                    else:
                        from src.wazuh.client import AlertFileReader
                        try:
                            tmp_reader = AlertFileReader(source)
                            raw = tmp_reader.read_new_alerts()
                            if raw:
                                inserted = alert_store.save_all(raw)
                                console.print(f"[green]Ingested {inserted} alerts from {source}[/green]")
                            else:
                                console.print(f"[yellow]No new alerts found in {source}[/yellow]")
                        except Exception as exc:
                            console.print(f"[red]Failed to ingest from {source}: {exc}[/red]")
                
                elif cmd == "investigate":
                    if len(parts) < 2:
                        console.print("[red]Usage: investigate <alert_id>[/red]")
                        continue
                    alert_id = parts[1]
                    record = alert_store.get(alert_id)
                    if record is None:
                        console.print(f"[red]Alert {alert_id} not found in database[/red]")
                        continue
                    
                    alert = Alert.model_validate(record.payload)
                    console.print(
                        f"\n[cyan]▶ Investigating[/cyan] alert [bold]{alert.id}[/bold] "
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
                
                else:
                    console.print(f"[red]Unknown command '{cmd}'. Type 'help' for available commands.[/red]")

        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]Shutdown signal received. Exiting…[/dim]")
            sys.exit(0)


if __name__ == "__main__":
    main()
