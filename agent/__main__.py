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
from typing import Any
from datetime import datetime, timedelta, timezone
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

def _banner(env: str, wazuh_url: str, ollama_url: str, mode: Any = None) -> None:
    """The startup banner, carrying the operating mode (issue #152).

    The mode line comes first and is a filled block rather than a footnote,
    because the failure this prevents is an operator reading a demonstration
    verdict as a real finding.
    """
    console.print()
    if mode is not None:
        console.print(f"[{mode.style}]  {mode.label}  [/]")
    console.rule("[bold cyan]Heimdall-CLI Agent[/bold cyan]")
    console.print(f"  [dim]Environment :[/dim]  [bold]{env}[/bold]")
    if mode is not None:
        console.print(f"  [dim]Mode        :[/dim]  [bold]{mode.label}[/bold]")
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

#: Printed in every argument error, so a mistake shows the whole surface.
ALERTS_USAGE = (
    "alerts [count|all] [--severity c,h] [--source wazuh] [--host h] "
    "[--user u] [--source-ip ip] [--rule id] [--since 1h] [--offset n]"
)


#: Suffixes accepted by `--since`, in seconds. An analyst types "1h", not
#: "3600", and certainly not an ISO timestamp.
_DURATION_UNITS: dict[str, int] = {
    "s": 1, "sec": 1, "secs": 1,
    "m": 60, "min": 60, "mins": 60,
    "h": 3600, "hr": 3600, "hrs": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
}


def parse_duration(raw: str) -> timedelta:
    """Turn "1h", "30m", "7d" into a timedelta.

    Rejects anything it does not understand rather than guessing a unit. A
    `--since 30` that silently meant 30 seconds when the operator meant
    minutes is a filter that quietly returns nothing.
    """
    text = raw.strip().lower()
    if not text:
        raise ValueError("--since needs a duration, e.g. 1h, 30m, 7d")

    digits = "".join(c for c in text if c.isdigit())
    unit = text[len(digits):].strip()
    if not digits:
        raise ValueError(f"--since expects a number and a unit, e.g. 1h; got {raw!r}")
    if not unit:
        raise ValueError(
            f"--since needs a unit on {raw!r}: one of "
            f"{', '.join(sorted(set(_DURATION_UNITS)))}"
        )
    if unit not in _DURATION_UNITS:
        raise ValueError(
            f"unknown duration unit {unit!r} in {raw!r}; use one of "
            f"{', '.join(sorted(set(_DURATION_UNITS)))}"
        )
    return timedelta(seconds=int(digits) * _DURATION_UNITS[unit])


#: Flags that take a value, mapped to the AlertQuery field they set.
_ALERT_VALUE_FLAGS: dict[str, str] = {
    "--severity": "severity",
    "--source": "source",
    "--host": "host",
    "--user": "user",
    "--source-ip": "source_ip",
    "--rule": "rule_id",
}


def parse_alerts_args(args: Sequence[str], *, now: datetime | None = None):
    """Parse `alerts` arguments into (AlertQuery, limit, offset).

    Returns the limit as None for `all`. Every unrecognised token raises with
    the usage, because a filter that was silently dropped reads as "there are
    no matching alerts" -- which is the same symptom as the bug in #153.
    """
    from src.wazuh.storage import AlertQuery

    limit: int | None = ALERTS_DEFAULT_LIMIT
    offset = 0
    fields: dict[str, object] = {}

    remaining = list(args)
    while remaining:
        token = remaining.pop(0)
        lowered = token.lower()

        if lowered in _ALERT_VALUE_FLAGS:
            if not remaining:
                raise ValueError(f"{lowered} needs a value, e.g. alerts {lowered} <value>")
            value = remaining.pop(0)
            field = _ALERT_VALUE_FLAGS[lowered]
            if field == "severity":
                # Several severities are useful in one go: an analyst wants
                # "critical and high", not two commands.
                fields[field] = [part for part in value.replace(" ", "").split(",") if part]
            else:
                fields[field] = value

        elif lowered == "--since":
            if not remaining:
                raise ValueError("--since needs a duration, e.g. alerts --since 1h")
            fields["since"] = (now or datetime.now(timezone.utc)) - parse_duration(remaining.pop(0))

        elif lowered in ("--offset", "-o"):
            if not remaining:
                raise ValueError("--offset needs a number, e.g. alerts 50 --offset 50")
            raw = remaining.pop(0)
            try:
                offset = int(raw)
            except ValueError:
                raise ValueError(f"--offset expects a number, got {raw!r}") from None
            if offset < 0:
                raise ValueError("--offset must not be negative")

        elif lowered in ("all", "--all"):
            limit = None

        elif token.startswith("-"):
            raise ValueError(
                f"unknown option {token!r}. Usage: {ALERTS_USAGE}"
            )

        else:
            try:
                limit = int(token)
            except ValueError:
                raise ValueError(
                    f"expected a count or 'all', got {token!r}. Usage: {ALERTS_USAGE}"
                ) from None
            if limit < 1:
                raise ValueError("count must be at least 1")

    return AlertQuery(**fields), limit, offset


def _query_alerts(store, args: Sequence[str], *, now: datetime | None = None):
    """Build and run an `alerts` query from REPL arguments."""
    query, limit, offset = parse_alerts_args(args, now=now)
    return store.page(query, limit=limit, offset=offset)


def _render_alerts(page) -> None:
    """Print one page of alerts, stating the real total.

    The header reports how many rows matched, not how many are on screen.
    Printing only the page size is what made 1,030 alerts look like 25.
    """
    if not page.alerts:
        console.print(f"[yellow]{page.summary()}[/yellow]")
        return

    from src.demo import is_demo_record

    # A demo alert is marked wherever it appears, not only inside the demo's
    # own output (issue #152). Storage isolation should mean these never show
    # up beside real alerts; if one ever does, it says so.
    demo_rows = [alert for alert in page.alerts if is_demo_record(alert)]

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
        synthetic = is_demo_record(alert)
        description = (alert.rule_description or "-")[:80]
        table.add_row(
            str(index),
            alert.ts.strftime("%Y-%m-%d %H:%M:%S") if alert.ts else "-",
            f"[{severity_style.get(severity, 'white')}]{severity}[/]",
            alert.rule_id or "-",
            alert.agent_name or alert.agent_id or "-",
            alert.source_ip or "-",
            (f"[black on yellow] DEMO [/] {description}" if synthetic else description),
        )

    console.print(table)
    if demo_rows:
        console.print(
            f"[bold black on yellow] {len(demo_rows)} of these are SYNTHETIC DEMO DATA [/]"
        )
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

    from src.demo import ModeState, demo_requested_from_environment, enter_demo_mode

    mode_state = ModeState()
    if demo_requested_from_environment():
        enter_demo_mode(mode_state)

    _banner(
        env=settings.agent_env,
        wazuh_url=settings.wazuh_api_url,
        ollama_url=settings.ollama_host,
        mode=mode_state.mode,
    )

    console.print("[dim]Initializing pipeline components…[/dim]")

    from src.wazuh.storage import AlertStore, StorageError
    alert_store = AlertStore(dsn=settings.postgres_dsn or "sqlite:///alerts.db")
    
    nodes = _build_nodes(settings, alert_store)

    # Response layer (issues #116, #117). Built here rather than inside
    # _build_nodes so the REPL can reach the gate directly for `pending`,
    # `approve` and `audit` without going through the graph.
    webhook_publisher = None
    try:
        from src.integrations.webhook import (
            WebhookPublisher,
            approval_requested_event,
            incident_event_from_state,
        )

        configured_publisher = WebhookPublisher.from_settings(settings)
        if configured_publisher.enabled:
            webhook_publisher = configured_publisher
    except Exception as exc:
        log.warning("SOAR webhook unavailable: %s: %s", type(exc).__name__, exc)

    approval_notifier = None
    if webhook_publisher is not None:
        approval_notifier = lambda request: webhook_publisher.publish(
            approval_requested_event(request)
        )

    approval_gate = None
    try:
        from src.response import ApprovalGate, ApprovalStore, AuditLog
        from src.response.factory import build_response_executor

        approval_gate = ApprovalGate(
            executor=build_response_executor(settings),
            store=ApprovalStore(),
            audit=AuditLog(),
            timeout_seconds=int(os.environ.get("APPROVAL_TIMEOUT_SECONDS", "900")),
            on_approval_requested=approval_notifier,
        )
        nodes.approval_gate = approval_gate
        log.info(
            "response layer ready (backend=%s, approval timeout=%ss)",
            approval_gate.executor.backend.name,
            approval_gate.timeout_seconds,
        )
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
        incident_notifier = None
        if webhook_publisher is not None:
            def incident_notifier(state):
                envelope = incident_event_from_state(state)
                if envelope is not None:
                    webhook_publisher.publish(envelope)

        runner = InvestigationRunner(app, on_complete=incident_notifier)

        # ------------------------------------------------------------------
        # Continuous Wazuh ingestion (issue #105)
        #   Wazuh -> AlertFileReader -> dedup -> queue -> investigation
        # Runs on background threads so the prompt below never blocks on
        # polling or on an investigation.
        # ------------------------------------------------------------------
        pipeline = None
        try:
            from src.ingestion.supervisor import IngestionSupervisor, build_sources

            def _investigate_queued(alert) -> None:
                run_id = f"inv-{alert.id}-{uuid4().hex[:8]}"
                runner.run(alert, investigation_id=run_id)

            # Every configured source, not just the Wazuh file (issue #155).
            # Sources that cannot run report why and are skipped; one missing
            # binary must not stop the rest from delivering.
            requested = os.environ.get("TELEMETRY_SOURCES", "")
            pipeline = IngestionSupervisor(
                store=alert_store,
                sources=build_sources(
                    settings,
                    include=[s.strip() for s in requested.split(",") if s.strip()] or None,
                ),
                poll_interval_seconds=float(
                    os.environ.get("WAZUH_POLL_INTERVAL_SECONDS", "5")
                ),
                investigate=_investigate_queued,
                auto_investigate=os.environ.get("AUTO_INVESTIGATE", "1") != "0",
            )
            healths = pipeline.start()
            running = [h for h in healths if h.state.value == "running"]
            console.print(
                f"[dim]Continuous ingestion started: {len(running)} of {len(healths)} "
                f"source(s), every {pipeline.poll_interval_seconds:g}s. "
                f"Type 'sources' for detail or 'watch' for live updates.[/dim]"
            )
            for health in healths:
                if health.state.value == "unavailable":
                    console.print(
                        f"[yellow]  {health.name} unavailable:[/yellow] {health.detail}"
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

        from agent.repl_commands import build_command_registry
        from src.cli.commands import CommandContext, CommandError

        if mode_state.is_demo:
            # Launched with --demo / HEIMDALL_DEMO. Announced rather than
            # merely set, because the issue forbids a silent mode.
            console.print(
                f"[bold black on yellow] {mode_state.mode.label} [/] "
                f"launched in demo mode; synthetic data in an isolated database"
            )

        command_registry = build_command_registry()
        context = CommandContext(
            console=console,
            settings=settings,
            alert_store=alert_store,
            nodes=nodes,
            pipeline=pipeline,
            approval_gate=approval_gate,
            investigations=investigations,
            soc_agent=soc_agent,
            registry=command_registry,
            runner=runner,
            mode_state=mode_state,
        )

        try:
            while True:
                try:
                    # The mode is in the prompt itself, so it is visible on
                    # every line rather than only at startup -- an operator who
                    # scrolled past the banner must still be able to tell.
                    prompt = (
                        "[bold yellow]heimdall (DEMO)>[/bold yellow]"
                        if mode_state.is_demo
                        else "[bold blue]heimdall>[/bold blue]"
                    )
                    cmd_line = Prompt.ask(prompt).strip()
                except KeyboardInterrupt:
                    console.print()
                    continue
                
                if not cmd_line:
                    continue
                
                parts = cmd_line.split()
                cmd = parts[0].lower()
                
                # Commands are data (issue #154). The registry owns dispatch
                # and generates `help`, so the two cannot disagree about what
                # exists. Anything it does not own is a question for the SOC
                # analyst, which is how plain English keeps working.
                try:
                    handled = command_registry.dispatch(cmd, context, parts[1:])
                except CommandError as exc:
                    console.print(f"[red]{exc}[/red]")
                    continue
                except Exception as exc:  # noqa: BLE001
                    log.exception("command %s failed", cmd)
                    console.print(f"[red]{cmd} failed: {type(exc).__name__}: {exc}[/red]")
                    continue

                if context.should_exit:
                    if pipeline is not None:
                        pipeline.stop()
                    break

                if handled:
                    continue

                # Not a command. A near miss on a real one is corrected rather
                # than sent to a model, which would answer a question nobody
                # asked and spend an inference doing it.
                hints = command_registry.unknown_lines(cmd)
                if hints:
                    for line in hints:
                        console.print(line)
                    continue

                if soc_agent is None or not getattr(soc_agent, "available", False):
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
