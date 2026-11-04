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
import shutil
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from uuid import uuid4

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

def _banner(env: str, wazuh_url: str, ollama_url: str) -> None:
    console.print()
    console.rule("[bold cyan]Heimdall-CLI Agent[/bold cyan]")
    console.print(f"  [dim]Environment :[/dim]  [bold]{env}[/bold]")
    console.print(f"  [dim]Wazuh API   :[/dim]  {wazuh_url}")
    console.print(f"  [dim]Ollama      :[/dim]  {ollama_url}")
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

def parse_investigate_args(parts: Sequence[str]) -> tuple[str, str | None, str | None]:
    """Parse `investigate <alert_id> [--memory PATH] [--disk PATH]`.

    Returns ``(alert_id, memory_image_path, disk_image_path)`` and raises
    ``ValueError`` with an operator-readable message on bad input. Paths are
    checked for existence here so an analyst learns about a typo immediately,
    rather than after the graph has run detection and triage.
    """
    if len(parts) < 2:
        raise ValueError("Usage: investigate <alert_id> [--memory <path>] [--disk <path>]")

    alert_id = parts[1]
    if alert_id.startswith("--"):
        raise ValueError("Usage: investigate <alert_id> [--memory <path>] [--disk <path>]")

    memory_path: str | None = None
    disk_path: str | None = None
    index = 2
    while index < len(parts):
        flag = parts[index]
        if flag in ("--memory", "--mem", "--memory-image"):
            key = "memory"
        elif flag in ("--disk", "--disk-image"):
            key = "disk"
        else:
            raise ValueError(f"Unknown option {flag!r}. Expected --memory or --disk.")
        if index + 1 >= len(parts):
            raise ValueError(f"{flag} needs a path")
        value = parts[index + 1]
        if value.startswith("--"):
            raise ValueError(f"{flag} needs a path, got option {value!r}")
        if not Path(value).is_file():
            raise ValueError(f"{key} image not found: {value}")
        if key == "memory":
            memory_path = value
        else:
            disk_path = value
        index += 2

    return alert_id, memory_path, disk_path


def _resolve_volatility_bin(configured: str) -> str:
    """Locate the Volatility 3 entry point.

    `volatility3` installs its `vol` script into the interpreter's own bin
    directory, which is on PATH for an activated virtualenv but not when the
    interpreter is invoked by absolute path (`.venv/bin/python ...`) or from a
    service manager. Resolving against `sys.executable` means memory forensics
    works in both cases instead of failing with a bare FileNotFoundError at the
    moment an analyst supplies an image.
    """
    if os.path.isabs(configured):
        return configured
    if shutil.which(configured):
        return configured
    candidate = Path(sys.executable).parent / configured
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    # Fall back to the configured name so the failure, if any, names the thing
    # the operator configured rather than a path they never chose.
    return configured


def _build_nodes(settings, alert_store):  # type: ignore[no-untyped-def]
    from src.orchestration.nodes import InvestigationNodes

    log = logging.getLogger(__name__)

    # ------------------------------------------------------------------
    # LLM client (shared — avoids opening two Ollama connections)
    # ------------------------------------------------------------------
    llm = None
    try:
        from src.reasoning.llm_client import LLMClient
        llm = LLMClient(
            host=settings.ollama_host,
            timeout=settings.llm_request_timeout,
            max_retries=settings.llm_max_retries,
        )
        log.info("LLM client ready (host=%s)", settings.ollama_host)
    except Exception as exc:
        log.warning("LLM client unavailable: %s", exc)

    # ------------------------------------------------------------------
    # Triage / LLM reasoning
    # ------------------------------------------------------------------
    triager = None
    if llm is not None:
        try:
            from src.reasoning.triage import AlertTriager
            triager = AlertTriager(llm_client=llm, model=settings.llm_primary_model)
            log.info("LLM triager ready (model=%s)", settings.llm_primary_model)
        except Exception as exc:
            log.warning("LLM triager unavailable: %s", exc)

    # ------------------------------------------------------------------
    # LSTM detector (NSL-KDD, Keras)
    # ------------------------------------------------------------------
    lstm_detector = None
    try:
        from src.detection.lstm_detector import LSTMDetector
        lstm_dir = os.path.join(settings.models_dir, "lstm")
        lstm_detector = LSTMDetector(model_dir=lstm_dir)
        log.info("LSTM detector ready (dir=%s)", lstm_dir)
    except Exception as exc:
        log.warning("LSTM detector unavailable: %s", exc)

    # ------------------------------------------------------------------
    # LSTM explainer (LIME) — wired only when LSTM loaded successfully
    # ------------------------------------------------------------------
    lstm_explainer = None
    if lstm_detector is not None:
        try:
            from src.xai.lime_explainer import LSTMExplainer
            lstm_explainer = LSTMExplainer(detector=lstm_detector)
            log.info("LSTM LIME explainer ready")
        except Exception as exc:
            log.warning("LSTM LIME explainer unavailable: %s", exc)

    # ------------------------------------------------------------------
    # CNN detector (CICIDS-2017, PyTorch) — uses models/cnn/
    # ------------------------------------------------------------------
    cnn_detector = None
    try:
        from src.detection.cnn_detector import CNNDetector
        cnn_dir = os.path.join(settings.models_dir, "cnn")
        cnn_detector = CNNDetector(model_dir=cnn_dir)
        log.info("CNN detector ready (dir=%s)", cnn_dir)
    except Exception as exc:
        log.warning("CNN detector unavailable: %s", exc)

    # ------------------------------------------------------------------
    # DetectionService (buffered LSTM + stateless CNN)
    # ------------------------------------------------------------------
    detection_service = None
    if lstm_detector is not None or cnn_detector is not None:
        try:
            from src.detection.mapping import MappingPolicy
            from src.detection.service import DetectionService
            mapping_policy = MappingPolicy.from_settings(settings)
            detection_service = DetectionService(
                lstm_detector=lstm_detector,
                cnn_detector=cnn_detector,
                lstm_explainer=lstm_explainer,
                alert_store=alert_store,
                mapping_policy=mapping_policy,
            )
            log.info(
                "Detection mapping policy: min_coverage=%s allow_partial_inference=%s "
                "(Wazuh alerts map to neither detector schema; see docs/input_schemas.md)",
                mapping_policy.min_coverage if mapping_policy.min_coverage is not None else "schema default",
                mapping_policy.allow_partial_inference,
            )
            log.info(
                "DetectionService ready (lstm=%s cnn=%s)",
                "yes" if lstm_detector else "no",
                "yes" if cnn_detector else "no",
            )
        except Exception as exc:
            log.warning("DetectionService unavailable: %s", exc)

    # Backward-compat: keep a single 'detector' reference for legacy paths
    detector = lstm_detector or cnn_detector
    explainer = lstm_explainer  # CNN explainer (SHAP) not yet wired end-to-end

    # ------------------------------------------------------------------
    # Report generator — pass LLM client so exec summaries are written
    # ------------------------------------------------------------------
    report_generator = None
    try:
        from src.forensics.report import ReportGenerator
        report_generator = ReportGenerator(
            llm_client=llm,
            model=settings.llm_primary_model,
        )
        log.info("Report generator ready (llm=%s)", "yes" if llm else "no")
    except Exception as exc:
        log.warning("Report generator unavailable: %s", exc)

    # ------------------------------------------------------------------
    # Hallucination guard
    # ------------------------------------------------------------------
    hallucination_guard = None
    if triager is not None and llm is not None:
        try:
            from src.reasoning.hallucination_guard import HallucinationGuard
            from src.reasoning.conflict_store import ConflictStore
            conflict_store = ConflictStore(dsn=settings.conflict_log_dsn) if settings.conflict_log_dsn else ConflictStore()
            hallucination_guard = HallucinationGuard(
                llm_client=llm,
                secondary_model=settings.llm_secondary_validator_model,
                store=conflict_store,
                secondary_validation_enabled=settings.llm_secondary_validation_enabled,
            )
            log.info("Hallucination guard ready")
        except Exception as exc:
            log.warning("Hallucination guard unavailable: %s", exc)

    # ------------------------------------------------------------------
    # Context window (cross-alert correlation for LLM)
    # ------------------------------------------------------------------
    context_window = None
    if alert_store is None:
        # A ContextWindow without a store constructs fine and then fails at
        # correlation time with an opaque AttributeError, which surfaces as a
        # failed `reason` node far from the real cause.
        log.info("No alert store supplied; cross-alert correlation disabled")
    else:
        try:
            from src.reasoning.context_window import ContextWindow
            context_window = ContextWindow(store=alert_store)
            log.info("Context window ready")
        except Exception as exc:
            log.warning("Context window unavailable: %s", exc)

    # ------------------------------------------------------------------
    # Threat-intelligence client (enrichment node)
    # ------------------------------------------------------------------
    ti_client = None
    if getattr(settings, "ti_enabled", True):
        try:
            from src.threat_intel.client import TIClient

            ti_client = TIClient(settings=settings)
            log.info("Threat-intel client ready (cache=%s)", settings.ti_cache_backend)
        except Exception as exc:
            log.warning("Threat-intel client unavailable: %s: %s", type(exc).__name__, exc)
    else:
        log.info("Threat intelligence disabled (TI_ENABLED=false); enrichment will skip")

    # ------------------------------------------------------------------
    # Volatility3 forensics client (memory images)
    # ------------------------------------------------------------------
    forensics_client = None
    try:
        from src.forensics.client import ForensicsClient

        forensics_client = ForensicsClient(volatility_bin=_resolve_volatility_bin(settings.volatility3_bin))
        log.info("Volatility3 forensics client ready (bin=%s)", forensics_client.volatility_bin)
    except Exception as exc:
        # Always report the cause. A silent "not available" here previously
        # hid a wiring bug (a class name that did not exist) for the entire
        # life of the feature, so the reason is never swallowed again.
        log.warning("Volatility3 forensics client unavailable: %s: %s", type(exc).__name__, exc)

    # ------------------------------------------------------------------
    # Disk forensics client (E01/raw images via pytsk3 + libewf)
    # ------------------------------------------------------------------
    disk_client = None
    try:
        from src.forensics.disk import DiskForensicsClient

        disk_client = DiskForensicsClient()
        log.info("Disk forensics client ready")
    except ImportError as exc:
        # pytsk3/libewf are native extensions and are genuinely optional.
        log.info(
            "Disk forensics unavailable (%s); install pytsk3 and libewf-python to enable it", exc
        )
    except Exception as exc:
        log.warning("Disk forensics client unavailable: %s: %s", type(exc).__name__, exc)

    # ------------------------------------------------------------------
    # Assemble the node graph
    # ------------------------------------------------------------------
    return InvestigationNodes(
        alert_store=alert_store,
        context_window=context_window,
        detector=detector,
        explainer=explainer,
        triager=triager,
        forensics_client=forensics_client,
        disk_client=disk_client,
        report_generator=report_generator,
        hallucination_guard=hallucination_guard,
        detection_service=detection_service,
        ti_client=ti_client,
    )


#: Rows shown by a bare `alerts`. A display default, deliberately not a cap:
#: `alerts 500` and `alerts all` both work. The defect in issue #153 was a
#: limit that could not be raised, so the table looked emptier than it was.
ALERTS_DEFAULT_LIMIT = 20


def _query_alerts(store, args: Sequence[str]):
    """Build and run an `alerts` query from REPL arguments.

    Accepts `alerts`, `alerts <count>`, `alerts all`, and `--offset <n>`.
    Raises ValueError with a usable message rather than guessing at a
    malformed argument -- silently falling back to the default is how a
    mistyped count becomes "the database only has 20 alerts".
    """
    from src.wazuh.storage import AlertQuery

    limit: int | None = ALERTS_DEFAULT_LIMIT
    offset = 0

    remaining = list(args)
    while remaining:
        token = remaining.pop(0)
        if token in ("--offset", "-o"):
            if not remaining:
                raise ValueError("--offset needs a number, e.g. alerts 50 --offset 50")
            raw = remaining.pop(0)
            try:
                offset = int(raw)
            except ValueError:
                raise ValueError(f"--offset expects a number, got {raw!r}") from None
            if offset < 0:
                raise ValueError("--offset must not be negative")
        elif token in ("all", "--all"):
            limit = None
        elif token.startswith("-"):
            raise ValueError(f"unknown option {token!r}. Usage: alerts [count|all] [--offset n]")
        else:
            try:
                limit = int(token)
            except ValueError:
                raise ValueError(
                    f"expected a count or 'all', got {token!r}. "
                    "Usage: alerts [count|all] [--offset n]"
                ) from None
            if limit < 1:
                raise ValueError("count must be at least 1")

    return store.page(AlertQuery(), limit=limit, offset=offset)


def _render_alerts(page) -> None:
    """Print one page of alerts, stating the real total.

    The header reports how many rows matched, not how many are on screen.
    Printing only the page size is what made 1,030 alerts look like 25.
    """
    if not page.alerts:
        console.print(f"[yellow]{page.summary()}[/yellow]")
        return

    table = Table(border_style="blue", header_style="bold")
    table.add_column("#", justify="right", style="dim")
    table.add_column("timestamp")
    table.add_column("severity")
    table.add_column("rule")
    table.add_column("host")
    table.add_column("source IP")
    table.add_column("description", overflow="fold")

    severity_style = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
        "info": "dim",
    }
    for index, alert in enumerate(page.alerts, start=page.offset + 1):
        severity = (alert.severity.value if alert.severity else "") or ""
        table.add_row(
            str(index),
            alert.ts.strftime("%Y-%m-%d %H:%M:%S") if alert.ts else "-",
            f"[{severity_style.get(severity, 'white')}]{severity}[/]",
            alert.rule_id or "-",
            alert.agent_name or alert.agent_id or "-",
            alert.source_ip or "-",
            (alert.rule_description or "-")[:80],
        )

    console.print(table)
    console.print(f"[dim]{page.summary()}[/dim]")
    if page.has_more:
        console.print(
            f"[dim]Next page: alerts {len(page.alerts)} --offset {page.next_offset}[/dim]"
        )


def _analyst_identity() -> str:
    """Who an approval is attributed to.

    The audit trail has to name a person, so this prefers an explicitly
    configured identity and falls back to the OS user. It is attribution for a
    local console, not authentication -- authenticating an external approver is
    the integration work in TG#6.
    """
    import getpass

    configured = os.environ.get("HEIMDALL_ANALYST")
    if configured:
        return configured
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - getuser is reliable on Linux
        return "analyst"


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
    )

    console.print("[dim]Initializing pipeline components…[/dim]")

    from src.wazuh.storage import AlertStore, StorageError
    alert_store = AlertStore(dsn=settings.postgres_dsn or "sqlite:///alerts.db")
    
    nodes = _build_nodes(settings, alert_store)

    # Response layer (issues #116, #117). Built here rather than inside
    # _build_nodes so the REPL can reach the gate directly for `pending`,
    # `approve` and `audit` without going through the graph.
    approval_gate = None
    try:
        from src.response import ApprovalGate, ApprovalStore, AuditLog, ResponseExecutor
        from src.response.allowlist import AssetAllowlist

        approval_gate = ApprovalGate(
            executor=ResponseExecutor(allowlist=AssetAllowlist.from_settings(settings)),
            store=ApprovalStore(),
            audit=AuditLog(),
            timeout_seconds=int(os.environ.get("APPROVAL_TIMEOUT_SECONDS", "900")),
        )
        nodes.approval_gate = approval_gate
        log.info("response layer ready (approval timeout=%ss)", approval_gate.timeout_seconds)
    except Exception as exc:
        log.warning("response layer unavailable: %s: %s", type(exc).__name__, exc)

    from src.wazuh.client import AlertFileReader
    reader: AlertFileReader | None = None
    if settings.wazuh_alerts_json_path:
        reader = AlertFileReader(settings.wazuh_alerts_json_path)
    else:
        log.warning("WAZUH_ALERTS_JSON_PATH not set — alert file reader disabled")

    from src.orchestration.graph import build_graph, sqlite_checkpointer, InvestigationRunner, default_checkpoint_path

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

    # default_checkpoint_path() selects a persistent OS-appropriate location
    # (XDG_STATE_HOME on Linux, %LOCALAPPDATA% on Windows) and respects the
    # CHECKPOINT_DB_PATH env override.  /tmp is deliberately avoided: on Linux
    # systemd-tmpfiles erases it on reboot, losing in-progress investigations.
    db_path = default_checkpoint_path()
    with sqlite_checkpointer(db_path) as checkpointer:
        app = build_graph(nodes, checkpointer=checkpointer)
        runner = InvestigationRunner(app)

        # ------------------------------------------------------------------
        # Continuous Wazuh ingestion (issue #105)
        #   Wazuh -> AlertFileReader -> dedup -> queue -> investigation
        # Runs on background threads so the prompt below never blocks on
        # polling or on an investigation.
        # ------------------------------------------------------------------
        pipeline = None
        try:
            from src.ingestion.pipeline import IngestionPipeline
            from src.wazuh.client import AlertFileReader

            def _investigate_queued(alert) -> None:
                run_id = f"inv-{alert.id}-{uuid4().hex[:8]}"
                runner.run(alert, investigation_id=run_id)

            pipeline = IngestionPipeline(
                reader=AlertFileReader(settings.wazuh_alerts_json_path),
                store=alert_store,
                poll_interval_seconds=float(
                    os.environ.get("WAZUH_POLL_INTERVAL_SECONDS", "5")
                ),
                investigate=_investigate_queued,
                auto_investigate=os.environ.get("AUTO_INVESTIGATE", "1") != "0",
            )
            pipeline.start()
            console.print(
                f"[dim]Continuous ingestion started "
                f"({settings.wazuh_alerts_json_path}, every "
                f"{pipeline.poll_interval_seconds:g}s). Type 'status' for throughput.[/dim]"
            )
        except Exception as exc:
            log.warning("Continuous ingestion unavailable: %s: %s", type(exc).__name__, exc)
            console.print(
                f"[yellow]Continuous ingestion unavailable ({exc}). "
                f"Manual 'ingest <file>' still works.[/yellow]"
            )

        # ------------------------------------------------------------------
        # Natural-language SOC analyst (issue #104)
        # ------------------------------------------------------------------
        investigations: dict = {}
        soc_agent = None
        try:
            from src.soc_agent.agent import SOCAnalystAgent
            from src.soc_agent.tools import build_registry

            registry = build_registry(
                alert_store=alert_store,
                runner=runner,
                ti_client=getattr(nodes, "ti_client", None),
                pipeline=pipeline,
                nodes=nodes,
                investigations=investigations,
            )
            soc_agent = SOCAnalystAgent(
                llm_client=getattr(getattr(nodes, "triager", None), "llm_client", None),
                registry=registry,
                model=settings.llm_primary_model,
            )
            if soc_agent.available:
                console.print(
                    f"[dim]SOC analyst ready ({settings.llm_primary_model}, "
                    f"{len(registry)} tools). Ask in plain English, or type 'help'.[/dim]\n"
                )
            else:
                console.print(
                    "[yellow]SOC analyst unavailable (no LLM). Explicit commands still work.[/yellow]\n"
                )
        except Exception as exc:
            log.warning("SOC analyst unavailable: %s: %s", type(exc).__name__, exc)

        try:
            while True:
                try:
                    cmd_line = Prompt.ask("[bold blue]heimdall>[/bold blue]").strip()
                except KeyboardInterrupt:
                    console.print()
                    continue
                
                if not cmd_line:
                    continue
                
                parts = cmd_line.split()
                cmd = parts[0].lower()
                
                if cmd in ("quit", "exit"):
                    if pipeline is not None:
                        pipeline.stop()
                    break
                
                elif cmd == "help":
                    console.print("[bold]Available commands:[/bold]")
                    console.print("  [cyan]help[/cyan]                  - Show this help message")
                    console.print("  [cyan]alerts [count][/cyan]        - Recent alerts; 'alerts all' for every row")
                    console.print("      [dim]--offset <n>[/dim]       - Skip n rows, for paging through large tables")
                    console.print("  [cyan]status[/cyan]                - Show agent status")
                    console.print("  [cyan]ingest <file|mock>[/cyan]    - Manually ingest alerts (continuous polling runs automatically)")
                    console.print("  [cyan]investigate <alert_id>[/cyan] - Run the investigation graph for a specific alert")
                    console.print("      [dim]--memory <path>[/dim]    - Also analyse a memory image with Volatility 3")
                    console.print("      [dim]--disk <path>[/dim]      - Also analyse a disk image (.E01/.raw/.dd/.img)")
                    console.print("  [cyan]pending[/cyan]               - Actions waiting for your approval")
                    console.print("  [cyan]approve <id> [reason][/cyan]  - Approve and execute a pending action")
                    console.print("  [cyan]reject <id> [reason][/cyan]   - Refuse a pending action")
                    console.print("  [cyan]audit [alert_id][/cyan]       - Decision trail; 'audit verify' checks the chain")
                    console.print("  [cyan]quit[/cyan]                  - Exit the agent")
                    console.print()
                    console.print("[bold]Or just ask in plain English:[/bold]")
                    console.print("  [dim]what happened with the latest high severity alert?[/dim]")
                    console.print("  [dim]investigate it[/dim]")
                    console.print("  [dim]why was it classified as malicious?[/dim]")
                    console.print("  [dim]show me the current health of Heimdall[/dim]")
                
                elif cmd == "alerts":
                    try:
                        page = _query_alerts(alert_store, parts[1:])
                    except (ValueError, StorageError) as exc:
                        console.print(f"[red]{exc}[/red]")
                        continue
                    _render_alerts(page)

                elif cmd == "status":
                    console.print("[bold]Agent Status:[/bold]")
                    console.print(f"  Ollama: {settings.ollama_host}")
                    console.print(f"  Wazuh URL: {settings.wazuh_api_url}")
                    backend = alert_store.describe_backend()
                    if "error" in backend:
                        console.print(f"  [red]Alert database: {backend['error']}[/red]")
                    else:
                        console.print(
                            f"  Alerts in DB: {backend['alert_count']} "
                            f"[dim]({backend['dialect']}: {backend.get('database') or backend['dsn']})[/dim]"
                        )
                    console.print(f"  Threat intel: {'enabled' if nodes.enrichment_agent.available else 'disabled'}")
                    if pipeline is None:
                        console.print("  [bold]Ingestion:[/bold] not running (manual 'ingest' only)")
                    else:
                        st = pipeline.status()
                        state = "running" if st["running"] else "stopped"
                        console.print(f"  [bold]Ingestion:[/bold] {state} (every {st['poll_interval_seconds']:g}s)")
                        console.print(f"    Polls: {st['polls']}  Read: {st['alerts_read']}  New: {st['alerts_new']}  Duplicates: {st['duplicates']}")
                        console.print(f"    Throughput: {st['alerts_per_minute']} alerts/min")
                        console.print(f"    Queue depth: {st['queue_depth']}  Investigated: {st['investigated']}  Failed: {st['investigation_failures']}")
                        if st["dropped_queue_full"]:
                            console.print(f"    [yellow]Dropped (queue full): {st['dropped_queue_full']}[/yellow]")
                        if st["last_poll_at"]:
                            console.print(f"    Last poll: {st['last_poll_at']}")
                        if st["last_error"]:
                            console.print(f"    [yellow]Last error: {st['last_error']}[/yellow]")
                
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
                
                elif cmd == "pending":
                    if approval_gate is None:
                        console.print("[yellow]No response layer configured.[/yellow]")
                        continue
                    from src.response import summarise_pending

                    for line in summarise_pending(approval_gate.pending()):
                        console.print(line)

                elif cmd in ("approve", "reject"):
                    if approval_gate is None:
                        console.print("[yellow]No response layer configured.[/yellow]")
                        continue
                    if len(parts) < 2:
                        console.print(f"[red]Usage: {cmd} <request_id> [reason][/red]")
                        continue
                    request = approval_gate.resolve(parts[1])
                    if request is None:
                        console.print(f"[red]No pending request matching {parts[1]!r}[/red]")
                        continue
                    reason = " ".join(parts[2:]) or None
                    try:
                        if cmd == "approve":
                            outcome = approval_gate.approve(request.id, actor=_analyst_identity(), reason=reason)
                            if outcome.request.status.value == "expired":
                                console.print(
                                    f"[yellow]{request.id} expired before it was approved; "
                                    f"nothing was executed.[/yellow]"
                                )
                            else:
                                status = outcome.result.status.value if outcome.result else "unknown"
                                console.print(
                                    f"[green]Approved[/green] {request.action.value} {request.target} "
                                    f"[dim]-> {status}[/dim]"
                                )
                        else:
                            approval_gate.reject(request.id, actor=_analyst_identity(), reason=reason)
                            console.print(
                                f"[yellow]Rejected[/yellow] {request.action.value} {request.target}"
                                + (f" [dim]({reason})[/dim]" if reason else "")
                            )
                    except Exception as exc:
                        console.print(f"[red]{exc}[/red]")

                elif cmd == "audit":
                    if approval_gate is None:
                        console.print("[yellow]No response layer configured.[/yellow]")
                        continue
                    if len(parts) > 1 and parts[1] == "verify":
                        verification = approval_gate.audit.verify()
                        style = "green" if verification.ok else "bold red"
                        console.print(f"[{style}]{verification.summary()}[/{style}]")
                        continue
                    alert_filter = parts[1] if len(parts) > 1 else None
                    console.print("[bold]Decision trail:[/bold]")
                    for line in approval_gate.audit.render(alert_id=alert_filter):
                        console.print(line)
                    verification = approval_gate.audit.verify()
                    if not verification.ok:
                        console.print(f"[bold red]{verification.summary()}[/bold red]")

                elif cmd == "investigate":
                    try:
                        alert_id, memory_image, disk_image = parse_investigate_args(parts)
                    except ValueError as exc:
                        console.print(f"[red]{exc}[/red]")
                        continue
                    if (memory_image or disk_image) and not nodes.forensics_agent.available:
                        console.print(
                            "[yellow]No forensic client is configured; the image will be "
                            "ignored and the forensics node will report a skip.[/yellow]"
                        )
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
                        import uuid
                        run_id = f"inv-{alert.id}-{uuid.uuid4().hex[:8]}"
                        state = runner.run(
                            alert,
                            investigation_id=run_id,
                            memory_image_path=memory_image,
                            disk_image_path=disk_image,
                        )
                        _render_report(state, alert.id)
                    except Exception as exc:
                        log.error("Investigation failed for alert %s: %s", alert.id, exc)
                        console.print(f"[red]Investigation error:[/red] {exc}")
                
                else:
                    # Anything that is not an explicit command is a question for
                    # the SOC analyst. Commands and natural language coexist.
                    if soc_agent is None or not soc_agent.available:
                        console.print(
                            f"[red]Unknown command '{cmd}'.[/red] "
                            "[dim]Natural language needs the SOC analyst model; "
                            "type 'help' for commands.[/dim]"
                        )
                        continue
                    try:
                        with console.status("[dim]thinking…[/dim]", spinner="dots"):
                            reply = soc_agent.ask(cmd_line)
                    except Exception as exc:
                        console.print(f"[red]SOC analyst error:[/red] {exc}")
                        continue
                    if reply.tool_calls:
                        console.print(f"[dim]  → {', '.join(reply.tool_calls)}[/dim]")
                    console.print(f"\n[bold cyan]Heimdall:[/bold cyan]\n{reply.text}\n")

        except EOFError:
            console.print("\n[dim]Shutdown signal received (EOF). Exiting…[/dim]")
            sys.exit(0)


if __name__ == "__main__":
    main()
