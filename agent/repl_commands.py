"""Every REPL command, as registry entries (issue #154, QoL#3).

Previously one ``if cmd == ... elif cmd == ...`` chain inside ``main()``, with a
hand-written help text beside it. Both problems that caused: the help drifted
from what was dispatched, and adding a command meant editing the parser.

Here each command is a :class:`~src.cli.commands.Command` with its own usage and
help, and ``help`` is generated from the same objects. Handlers take
``(context, args)`` and raise
:class:`~src.cli.commands.CommandError` for anything the operator should see --
never a traceback.

Behaviour of the pre-existing commands is unchanged; they were moved, not
rewritten. ``explain``, ``forensics``, ``report``, ``health``, ``models``,
``sources`` and ``version`` are new.
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Sequence

from src.cli.commands import Command, CommandContext, CommandError, CommandRegistry

logger = logging.getLogger(__name__)


# ── Alerts ──────────────────────────────────────────────────────────────────


def cmd_alerts(ctx: CommandContext, args: Sequence[str]) -> None:
    from agent.__main__ import _query_alerts, _render_alerts
    from src.wazuh.storage import StorageError

    try:
        page = _query_alerts(ctx.alert_store, args)
    except ValueError as exc:
        raise CommandError(str(exc)) from None
    except StorageError as exc:
        raise CommandError(str(exc)) from None
    _render_alerts(page)


# ── Investigation ───────────────────────────────────────────────────────────


def _require_alert(ctx: CommandContext, args: Sequence[str], command: str):
    """Fetch the alert an id-taking command was given, or refuse clearly."""
    if not args:
        raise CommandError(f"Usage: {command} <alertID>")
    alert_id = args[0]
    record = ctx.alert_store.get(alert_id)
    if record is None:
        raise CommandError(
            f"No alert with id {alert_id!r}. Use `alerts` to list ids, or "
            f"`alerts --host <host>` to narrow by host."
        )
    from src.models.alert import Alert

    return alert_id, Alert.model_validate(record.payload)


def cmd_investigate(ctx: CommandContext, args: Sequence[str]) -> None:
    from agent.__main__ import _render_report, parse_investigate_args

    try:
        alert_id, memory_image, disk_image = parse_investigate_args(["investigate", *args])
    except ValueError as exc:
        raise CommandError(str(exc)) from None

    if (memory_image or disk_image) and not ctx.nodes.forensics_agent.available:
        ctx.console.print(
            "[yellow]No forensic client is configured; the image will be "
            "ignored and the forensics node will report a skip.[/yellow]"
        )

    _, alert = _require_alert(ctx, [alert_id], "investigate")
    ctx.console.print(
        f"\n[cyan]▶ Investigating[/cyan] alert [bold]{alert.id}[/bold] "
        f"[dim]({alert.severity.value}"
        + (f", {alert.rule_description}" if alert.rule_description else "")
        + ")[/dim]"
    )
    try:
        run_id = f"inv-{alert.id}-{uuid.uuid4().hex[:8]}"
        state = ctx.runner.run(
            alert,
            investigation_id=run_id,
            memory_image_path=memory_image,
            disk_image_path=disk_image,
        )
        _render_report(state, alert.id)
    except Exception as exc:  # noqa: BLE001 - reported, never a traceback
        logger.error("Investigation failed for alert %s: %s", alert.id, exc)
        raise CommandError(f"Investigation error: {exc}") from None


def cmd_explain(ctx: CommandContext, args: Sequence[str]) -> None:
    """Explain one alert in natural language, without investigating it.

    Three sources, in order of preference, so the cheap path is the default:

    1. A stored investigation -- reuse what `investigate` already produced.
    2. The reasoning service, called once for this alert.
    3. The evidence alone, when no model is available.

    Forensics is never started from here. The issue is explicit about that and
    it is the right boundary: asking what an alert means must not acquire a
    memory image.
    """
    from src.cli.explain import build_explanation, render_explanation

    alert_id, alert = _require_alert(ctx, args, "explain")
    refresh = any(a.lower() in ("--refresh", "--rerun") for a in args[1:])

    stored = (ctx.investigations or {}).get(alert_id)
    triage = None
    detection = None
    classification = None
    provenance = "evidence only (no model consulted)"
    model = None

    if stored is not None and not refresh:
        triage = stored.get("decision") or stored.get("triage")
        detection = stored.get("detection")
        classification = stored.get("classification")
        provenance = "stored investigation"
        model = (stored.get("meta") or {}).get("model")
    else:
        triager = getattr(ctx.nodes, "triager", None) if ctx.nodes else None
        if triager is not None and getattr(triager, "llm_client", None) is not None:
            ctx.console.print("[dim]Asking the reasoning service… (no forensics)[/dim]")
            try:
                from src.reasoning.context_window import CorrelationContext

                context = CorrelationContext(
                    alert_id=alert.id, related_alerts=[], summary_text="",
                    token_estimate=0, truncated=False,
                )
                triage = triager.triage(alert, context)
                provenance = "reasoning service, called now"
                model = getattr(triager, "model", None)
            except Exception as exc:  # noqa: BLE001
                # A model failure must not lose the observed half of the
                # explanation, which is the half that is always true.
                logger.warning("explain: reasoning service failed: %s", exc)
                ctx.console.print(
                    f"[yellow]The reasoning service failed ({type(exc).__name__}); "
                    f"showing the evidence without a verdict.[/yellow]"
                )
                provenance = "evidence only (the reasoning service failed)"

    explanation = build_explanation(
        alert,
        triage=triage,
        detection=detection,
        classification=classification,
        provenance=provenance,
    )
    explanation.model = model
    render_explanation(explanation, ctx.console)


def cmd_forensics(ctx: CommandContext, args: Sequence[str]) -> None:
    """Show the forensic findings recorded for an alert.

    A reader, not a collector: it reports what an investigation already
    gathered. Acquiring new evidence needs `investigate --memory/--disk`,
    because that touches a disk image and should be an explicit request.
    """
    alert_id, alert = _require_alert(ctx, args, "forensics")
    stored = (ctx.investigations or {}).get(alert_id)
    if stored is None:
        raise CommandError(
            f"No investigation recorded for {alert_id}. Run `investigate {alert_id}` "
            f"first, adding --memory <path> or --disk <path> to collect evidence."
        )

    forensics = stored.get("forensics") or stored.get("forensic_report")
    if not forensics:
        ctx.console.print(
            f"[yellow]{alert_id} was investigated, but the forensics node recorded "
            f"nothing.[/yellow]"
        )
        reason = (stored.get("node_timings") or {})
        ctx.console.print(
            "[dim]That is the expected outcome when no memory or disk image was "
            "supplied: forensics skips rather than inventing findings.[/dim]"
        )
        if reason:
            ctx.console.print(f"[dim]Node timings: {reason}[/dim]")
        return

    from rich.panel import Panel

    ctx.console.print(
        Panel(
            _format_mapping(forensics),
            title=f"[bold]forensics {alert_id}[/bold]",
            border_style="blue",
        )
    )


def cmd_respond(ctx: CommandContext, args: Sequence[str]) -> None:
    """Show the severity-driven response plan for an alert, executing nothing.

    A plan, not an action. Every recommendation arrives with its framework
    reference, the evidence it rests on, what it would do, what that costs, and
    whether a human must authorise it -- which is the information an operator
    needs *before* approving, and which `pending`/`approve` deliberately do not
    re-derive.

    Nothing here runs. Execution goes through the approval gate.
    """
    from rich.table import Table

    from src.response.playbook import ExecutionMode
    from src.response.workflow import ExecutionStatus, plan_response

    alert_id, alert = _require_alert(ctx, args, "respond")
    flags = {a.lower() for a in args[1:]}
    on_request = "--recommend" in flags or "--force" in flags
    mode = ExecutionMode.DRY_RUN if "--dry-run" in flags else ExecutionMode.APPROVAL_REQUIRED

    stored = (ctx.investigations or {}).get(alert_id) or {}
    techniques = list(alert.mitre_techniques or [])

    # Evidence names must match what the verdict module profiles, or the
    # recommendations would be filtered against a vocabulary nothing produces.
    from src.reasoning.verdict import profile_evidence

    profile = profile_evidence(
        alert,
        detection=stored.get("detection"),
        triage=stored.get("decision") or stored.get("triage"),
        forensics=stored.get("forensics"),
        enrichment=stored.get("enrichment"),
    )
    available = [item.name for item in profile.present]

    plan = plan_response(
        alert=alert, techniques=techniques, available_evidence=available,
        mode=mode, on_request=on_request,
    )

    ctx.console.print(
        f"\n[bold]{plan.tier.value.upper()}[/bold] severity — {plan.policy.description}"
    )
    for note in plan.notes:
        ctx.console.print(f"  [dim]{note}[/dim]")

    if not plan.recommendations:
        if plan.policy.mitigations_on_request_only:
            ctx.console.print(
                f"\n[dim]Run `respond {alert_id} --recommend` to generate recommendations "
                f"at this severity.[/dim]"
            )
        _print_investigative_steps(ctx, techniques, available)
        return

    table = Table(border_style="blue", header_style="bold", title="Response recommendations")
    table.add_column("status")
    table.add_column("action", overflow="fold")
    table.add_column("framework")
    table.add_column("approval")
    table.add_column("risk", overflow="fold")

    styles = {
        ExecutionStatus.PROPOSED: "green",
        ExecutionStatus.PREPARED: "green",
        ExecutionStatus.AWAITING_APPROVAL: "yellow",
        ExecutionStatus.DRY_RUN: "cyan",
        ExecutionStatus.REFUSED: "red",
    }
    for rec in plan.recommendations:
        style = styles.get(rec.execution_status, "white")
        table.add_row(
            f"[{style}]{rec.execution_status.value}[/]",
            rec.suggested_action + (
                f"\n[dim]{rec.refusal_reason}[/dim]" if rec.refusal_reason else ""
            ),
            rec.framework_reference or "-",
            "human" if rec.approval_required else "policy",
            rec.operational_risk[:80] or "-",
        )
    ctx.console.print(table)

    ctx.console.print(
        "[dim]Nothing above has run. Approving an action is a separate step "
        "(`pending`, then `approve <id>`).[/dim]"
    )
    _print_investigative_steps(ctx, techniques, available)


def _print_investigative_steps(ctx: CommandContext, techniques, available) -> None:
    """What to do next, which is never empty."""
    from src.mitigation import next_steps

    steps = next_steps(techniques=list(techniques), available_evidence=available)
    if not steps.investigative:
        return
    ctx.console.print("\n[bold]What to do next[/bold]")
    for step in steps.investigative:
        ctx.console.print(f"  [green]-[/green] {step}")


def cmd_report(ctx: CommandContext, args: Sequence[str]) -> None:
    """Re-render the investigation report for an alert."""
    from agent.__main__ import _render_report

    alert_id, _alert = _require_alert(ctx, args, "report")
    stored = (ctx.investigations or {}).get(alert_id)
    if stored is None:
        raise CommandError(
            f"No investigation recorded for {alert_id}. Run `investigate {alert_id}` first."
        )
    _render_report(stored, alert_id)


# ── System ──────────────────────────────────────────────────────────────────


def cmd_status(ctx: CommandContext, args: Sequence[str]) -> None:
    console, settings = ctx.console, ctx.settings
    console.print("[bold]Agent Status:[/bold]")
    console.print(f"  Ollama: {settings.ollama_host}")
    console.print(f"  Wazuh URL: {settings.wazuh_api_url}")

    backend = ctx.alert_store.describe_backend()
    if "error" in backend:
        console.print(f"  [red]Alert database: {backend['error']}[/red]")
    else:
        console.print(
            f"  Alerts in DB: {backend['alert_count']} "
            f"[dim]({backend['dialect']}: {backend.get('database') or backend['dsn']})[/dim]"
        )

    enrichment = getattr(getattr(ctx.nodes, "enrichment_agent", None), "available", False)
    console.print(f"  Threat intel: {'enabled' if enrichment else 'disabled'}")

    if ctx.pipeline is None:
        console.print("  [bold]Ingestion:[/bold] not running (manual 'ingest' only)")
    else:
        st = ctx.pipeline.status()
        state = "running" if st["running"] else "stopped"
        console.print(f"  [bold]Ingestion:[/bold] {state} (every {st['poll_interval_seconds']:g}s)")
        if "sources" in st:
            console.print(
                f"    Sources: {st['sources_running']} running, "
                f"{st['sources_unavailable']} unavailable, {st['sources_failed']} failing "
                f"[dim](of {st['sources_total']}; 'sources' for detail)[/dim]"
            )
        console.print(
            f"    Polls: {st['polls']}  Read: {st['alerts_read']}  "
            f"New: {st['alerts_new']}  Duplicates: {st['duplicates']}"
        )
        console.print(f"    Throughput: {st['alerts_per_minute']} alerts/min")
        console.print(
            f"    Queue depth: {st['queue_depth']}  Investigated: {st['investigated']}  "
            f"Failed: {st['investigation_failures']}"
        )
        if st["dropped_queue_full"]:
            console.print(f"    [yellow]Dropped (queue full): {st['dropped_queue_full']}[/yellow]")
        if st["last_poll_at"]:
            console.print(f"    Last poll: {st['last_poll_at']}")
        if st["last_error"]:
            console.print(f"    [yellow]Last error: {st['last_error']}[/yellow]")


def cmd_health(ctx: CommandContext, args: Sequence[str]) -> None:
    """One line per subsystem: up, down, or not configured.

    `status` describes the running pipeline in detail. `health` answers the
    different question of what is and is not working, which is what you want
    before concluding that Heimdall is broken.
    """
    from rich.table import Table

    table = Table(border_style="blue", header_style="bold")
    table.add_column("subsystem")
    table.add_column("state")
    table.add_column("detail", overflow="fold")

    def row(name: str, ok: bool | None, detail: str) -> None:
        state = (
            "[green]ok[/green]" if ok
            else "[dim]not configured[/dim]" if ok is None
            else "[red]unavailable[/red]"
        )
        table.add_row(name, state, detail)

    backend = ctx.alert_store.describe_backend()
    row(
        "alert database",
        "error" not in backend,
        backend.get("error") or f"{backend['dialect']}, {backend['alert_count']} alerts",
    )

    nodes = ctx.nodes
    detection = getattr(getattr(nodes, "detection_agent", None), "available", None)
    row("detection", detection, "CNN/LSTM detectors" if detection else "no detector loaded")

    triager = getattr(nodes, "triager", None) if nodes else None
    llm_ok = triager is not None and getattr(triager, "llm_client", None) is not None
    row(
        "reasoning (LLM)",
        llm_ok,
        f"{ctx.settings.ollama_host}, model {getattr(triager, 'model', '-')}"
        if llm_ok else f"no model reachable at {ctx.settings.ollama_host}",
    )

    enrichment = getattr(getattr(nodes, "enrichment_agent", None), "available", None)
    row("threat intel", enrichment, "providers configured" if enrichment else "disabled or no API keys")

    forensics = getattr(getattr(nodes, "forensics_agent", None), "available", None)
    row("forensics", forensics, "Volatility/Autopsy reachable" if forensics else "no forensic client")

    row(
        "ingestion",
        None if ctx.pipeline is None else bool(ctx.pipeline.status()["running"]),
        "manual `ingest` only" if ctx.pipeline is None else "continuous polling",
    )
    row(
        "response layer",
        None if ctx.approval_gate is None else True,
        "not configured" if ctx.approval_gate is None
        else f"{len(ctx.approval_gate.pending())} action(s) awaiting approval",
    )
    soc = ctx.soc_agent
    row(
        "SOC analyst",
        None if soc is None else bool(getattr(soc, "available", False)),
        "plain-English questions" if soc is not None and getattr(soc, "available", False)
        else "unavailable; explicit commands still work",
    )

    ctx.console.print(table)


def cmd_models(ctx: CommandContext, args: Sequence[str]) -> None:
    """Which models are configured and which actually loaded."""
    from rich.table import Table

    table = Table(border_style="blue", header_style="bold")
    table.add_column("role")
    table.add_column("model")
    table.add_column("loaded")
    table.add_column("detail", overflow="fold")

    settings = ctx.settings
    nodes = ctx.nodes

    detector = getattr(nodes, "detection_agent", None)
    service = getattr(detector, "service", None) or getattr(detector, "detection_service", None)
    for label, attr in (("CNN flow classifier", "cnn_detector"), ("LSTM sequence detector", "lstm_detector")):
        instance = getattr(service, attr, None) if service else None
        loaded = instance is not None
        version = getattr(instance, "checkpoint_filename", "") if loaded else ""
        table.add_row(
            label,
            version or "-",
            "[green]yes[/green]" if loaded else "[red]no[/red]",
            f"sha256 {getattr(instance, 'checkpoint_sha256', '')[:12]}" if loaded else "checkpoint not loaded",
        )

    triager = getattr(nodes, "triager", None)
    llm_ok = triager is not None and getattr(triager, "llm_client", None) is not None
    table.add_row(
        "LLM primary (triage)",
        getattr(settings, "llm_primary_model", "-"),
        "[green]yes[/green]" if llm_ok else "[red]no[/red]",
        settings.ollama_host,
    )
    table.add_row(
        "LLM validator",
        getattr(settings, "llm_validator_model", "-"),
        "[dim]on demand[/dim]",
        "used by the hallucination guard",
    )
    table.add_row(
        "LLM secondary validator",
        getattr(settings, "llm_secondary_validator_model", "-"),
        "[green]enabled[/green]" if getattr(settings, "llm_secondary_validation_enabled", False)
        else "[dim]disabled[/dim]",
        "can raise severity, never clear an alert",
    )
    ctx.console.print(table)


def cmd_sources(ctx: CommandContext, args: Sequence[str]) -> None:
    """Telemetry sources: live health when running, otherwise what is stored.

    Live health is the more useful answer -- it distinguishes "configured and
    delivering" from "configured, running, and silent since Tuesday", which
    stored counts cannot.
    """
    status = ctx.pipeline.status() if ctx.pipeline is not None else {}
    if status.get("sources"):
        _render_source_health(ctx, status)
        return
    _render_stored_sources(ctx)


def _render_source_health(ctx: CommandContext, status: dict) -> None:
    from rich.table import Table

    table = Table(border_style="blue", header_style="bold")
    table.add_column("source")
    table.add_column("state")
    table.add_column("polls", justify="right")
    table.add_column("read", justify="right")
    table.add_column("new", justify="right")
    table.add_column("dupes", justify="right")
    table.add_column("last delivered")
    table.add_column("detail", overflow="fold")

    styles = {
        "running": "green", "stopped": "dim",
        "unavailable": "yellow", "failed": "red",
    }
    for source in status["sources"]:
        state = source["state"]
        detail = source["last_error"] or source["detail"]
        table.add_row(
            source["name"],
            f"[{styles.get(state, 'white')}]{state}[/]",
            str(source["polls"]),
            str(source["events_read"]),
            str(source["alerts_new"]),
            str(source["duplicates"]),
            (source["last_success_at"] or "never")[:19],
            detail[:70],
        )
    ctx.console.print(table)
    ctx.console.print(
        f"[dim]{status['alerts_new']} alerts ingested since start, "
        f"{status['alerts_per_minute']}/min; queue depth {status['queue_depth']}[/dim]"
    )


def _render_stored_sources(ctx: CommandContext) -> None:
    from rich.table import Table

    from src.wazuh.storage import AlertQuery

    table = Table(border_style="blue", header_style="bold")
    table.add_column("source")
    table.add_column("alerts", justify="right")
    table.add_column("latest")

    total = ctx.alert_store.count()
    seen: list[tuple[str, int, str]] = []
    # Derived from what is actually stored rather than from configuration: a
    # configured source that has delivered nothing is the interesting case, and
    # it shows up here as absent.
    for name in ("wazuh", "journalctl", "osquery", "tshark", "enterprise_generator", "manual"):
        count = ctx.alert_store.count(AlertQuery(source=name))
        if not count:
            continue
        newest = ctx.alert_store.page(AlertQuery(source=name), limit=1).alerts
        latest = newest[0].ts.strftime("%Y-%m-%d %H:%M:%S") if newest and newest[0].ts else "-"
        seen.append((name, count, latest))

    for name, count, latest in sorted(seen, key=lambda row: row[1], reverse=True):
        table.add_row(name, str(count), latest)

    accounted = sum(count for _n, count, _l in seen)
    if total > accounted:
        table.add_row("[dim]other[/dim]", str(total - accounted), "-")

    if not seen and not total:
        ctx.console.print("[yellow]No alerts stored yet, so no source has delivered anything.[/yellow]")
        return
    ctx.console.print(table)
    ctx.console.print(f"[dim]{total} alerts in total[/dim]")


def cmd_watch(ctx: CommandContext, args: Sequence[str]) -> None:
    """Live view of ingestion and the newest alerts, until Ctrl+C.

    Ctrl+C returns to the REPL; it does not exit the application. `quit`
    remains the only way out, which the issue asks for explicitly -- an
    operator who hits Ctrl+C to stop watching should not lose their session.
    """
    from rich.live import Live
    from rich.table import Table

    interval = 2.0
    if args:
        try:
            interval = float(args[0])
        except ValueError:
            raise CommandError(f"Usage: watch [refresh-seconds]; got {args[0]!r}") from None
        if interval < 0.2:
            raise CommandError("refresh interval must be at least 0.2s")

    def frame():
        from rich.console import Group

        parts = []
        status = ctx.pipeline.status() if ctx.pipeline is not None else {}
        if status.get("sources"):
            table = Table(border_style="blue", header_style="bold", title="Ingestion")
            table.add_column("source")
            table.add_column("state")
            table.add_column("read", justify="right")
            table.add_column("new", justify="right")
            table.add_column("last delivered")
            styles = {"running": "green", "stopped": "dim", "unavailable": "yellow", "failed": "red"}
            for source in status["sources"]:
                table.add_row(
                    source["name"],
                    f"[{styles.get(source['state'], 'white')}]{source['state']}[/]",
                    str(source["events_read"]),
                    str(source["alerts_new"]),
                    (source["last_success_at"] or "never")[:19],
                )
            parts.append(table)
        else:
            from rich.text import Text

            parts.append(Text("No ingestion supervisor is running.", style="yellow"))

        recent = Table(border_style="cyan", header_style="bold", title="Newest alerts")
        recent.add_column("timestamp")
        recent.add_column("severity")
        recent.add_column("host")
        recent.add_column("description", overflow="ellipsis", max_width=60)
        try:
            for alert in ctx.alert_store.page(limit=8).alerts:
                recent.add_row(
                    alert.ts.strftime("%H:%M:%S") if alert.ts else "-",
                    alert.severity.value if alert.severity else "-",
                    alert.agent_name or alert.agent_id or "-",
                    alert.rule_description or "-",
                )
        except Exception as exc:  # noqa: BLE001
            from rich.text import Text

            recent = Text(f"alert read failed: {exc}", style="red")
        parts.append(recent)

        from rich.text import Text

        parts.append(Text("Ctrl+C returns to the prompt; 'quit' exits.", style="dim"))
        return Group(*parts)

    ctx.console.print("[dim]Watching. Ctrl+C returns to the prompt.[/dim]")
    try:
        with Live(frame(), console=ctx.console, refresh_per_second=4, screen=False) as live:
            while True:
                time.sleep(interval)
                live.update(frame())
    except KeyboardInterrupt:
        # Caught here so the REPL survives. Ctrl+C is "stop watching", not
        # "exit", and conflating them loses the session.
        ctx.console.print("\n[dim]Stopped watching.[/dim]")


def cmd_ingest(ctx: CommandContext, args: Sequence[str]) -> None:
    if not args:
        raise CommandError("Usage: ingest <file|mock>")
    source = args[0]
    console = ctx.console

    if source == "mock":
        from src.models.alert import Alert, Severity

        alert = Alert(
            id=str(uuid.uuid4()),
            ts=datetime.now(timezone.utc),
            severity=Severity.HIGH,
            rule_id="1000",
            rule_description="Mock Interactive Alert",
            source_ip="192.168.1.100",
        )
        ctx.alert_store.save_all([alert])
        console.print(f"[green]Ingested mock alert {alert.id}[/green]")
        return

    from src.wazuh.client import AlertFileReader

    try:
        reader = AlertFileReader(source)
        raw = reader.read_new_alerts()
        if raw:
            inserted = ctx.alert_store.save_all(raw)
            console.print(f"[green]Ingested {inserted} alerts from {source}[/green]")
        else:
            console.print(f"[yellow]No new alerts found in {source}[/yellow]")
    except Exception as exc:  # noqa: BLE001
        raise CommandError(f"Failed to ingest from {source}: {exc}") from None


# ── Response ────────────────────────────────────────────────────────────────


def cmd_pending(ctx: CommandContext, args: Sequence[str]) -> None:
    from src.response import summarise_pending

    requests = ctx.approval_gate.pending()
    if not requests:
        ctx.console.print("[green]Nothing is waiting for approval.[/green]")
        return
    for line in summarise_pending(requests):
        ctx.console.print(line)


def _decide(ctx: CommandContext, args: Sequence[str], decision: str) -> None:
    from agent.__main__ import _analyst_identity

    if not args:
        raise CommandError(f"Usage: {decision} <request_id> [reason]")
    request = ctx.approval_gate.resolve(args[0])
    if request is None:
        raise CommandError(
            f"No pending request matching {args[0]!r}. Use `pending` to list them."
        )
    reason = " ".join(args[1:]) or None

    try:
        if decision == "approve":
            outcome = ctx.approval_gate.approve(
                request.id, actor=_analyst_identity(), reason=reason
            )
            if outcome.request.status.value == "expired":
                ctx.console.print(
                    f"[yellow]{request.id} expired before it was approved; "
                    f"nothing was executed.[/yellow]"
                )
            else:
                status = outcome.result.status.value if outcome.result else "unknown"
                ctx.console.print(
                    f"[green]Approved[/green] {request.action.value} {request.target} "
                    f"[dim]-> {status}[/dim]"
                )
        else:
            ctx.approval_gate.reject(request.id, actor=_analyst_identity(), reason=reason)
            ctx.console.print(
                f"[yellow]Rejected[/yellow] {request.action.value} {request.target}"
                + (f" [dim]({reason})[/dim]" if reason else "")
            )
    except Exception as exc:  # noqa: BLE001
        raise CommandError(str(exc)) from None


def cmd_approve(ctx: CommandContext, args: Sequence[str]) -> None:
    _decide(ctx, args, "approve")


def cmd_reject(ctx: CommandContext, args: Sequence[str]) -> None:
    _decide(ctx, args, "reject")


def cmd_audit(ctx: CommandContext, args: Sequence[str]) -> None:
    gate = ctx.approval_gate
    console = ctx.console

    if args and args[0] == "verify":
        verification = gate.audit.verify()
        style = "green" if verification.ok else "bold red"
        console.print(f"[{style}]{verification.summary()}[/{style}]")
        return

    alert_filter = args[0] if args else None
    console.print("[bold]Decision trail:[/bold]")
    for line in gate.audit.render(alert_id=alert_filter):
        console.print(line)
    verification = gate.audit.verify()
    if not verification.ok:
        console.print(f"[bold red]{verification.summary()}[/bold red]")


# ── Demonstrations ──────────────────────────────────────────────────────────


def cmd_demo(ctx: CommandContext, args: Sequence[str]) -> None:
    """List, run or reset demonstrations.

    Dispatches on the first argument rather than registering three commands,
    because the issue specifies this surface: `demo --list`, `demo <name>`,
    and a reset that cannot touch operational data.
    """
    if not args or args[0] in ("--list", "-l", "list"):
        _demo_list(ctx)
        return
    if args[0] in ("--reset", "reset"):
        _demo_reset(ctx, args[1:])
        return
    _demo_run(ctx, args)


def _demo_list(ctx: CommandContext) -> None:
    """Every registered demonstration, generated from the registry."""
    from rich.table import Table

    registry = _demo_registry(ctx)
    table = Table(
        border_style="yellow", header_style="bold",
        title="HEIMDALL DEMO SCENARIOS", title_style="bold yellow",
    )
    table.add_column("#", justify="right", style="dim")
    table.add_column("name")
    table.add_column("category")
    table.add_column("expected severity")
    table.add_column("data")
    table.add_column("runs in", justify="right")
    table.add_column("ready")
    table.add_column("description", overflow="fold")

    for index, entry in enumerate(registry.listing(), start=1):
        ready = (
            "[green]yes[/green]" if entry["runnable"]
            else "[red]no[/red]"
        )
        if entry["runnable"] and entry["dependency_notes"]:
            ready = "[yellow]degraded[/yellow]"
        table.add_row(
            str(index),
            entry["name"],
            entry["category"],
            entry["expected_severity"],
            entry["provenance"],
            f"~{entry['duration_seconds']}s" if entry["duration_seconds"] else "varies",
            ready,
            entry["description"],
        )
    ctx.console.print(table)

    for entry in registry.listing():
        for note in entry["dependency_notes"]:
            ctx.console.print(f"  [yellow]{entry['name']}:[/yellow] {note}")

    ctx.console.print(
        "\n[dim]Usage: demo <demo-name>   ·   demo --reset   ·   "
        "all scenarios use synthetic data in an isolated database[/dim]"
    )


def _demo_run(ctx: CommandContext, args: Sequence[str]) -> None:
    from src.demo import DemoRunError, run_demo

    registry = _demo_registry(ctx)
    name = args[0]
    scenario = registry.resolve(name)
    if scenario is None:
        suggestions = registry.suggest(name)
        message = f"No demonstration called {name!r}."
        if suggestions:
            message += f" Did you mean: {', '.join(suggestions)}?"
        message += f" Available: {', '.join(registry.names())}"
        raise CommandError(message)

    flags = {a.lower() for a in args[1:]}
    allow_llm = "--live" in flags
    seed = 7
    for index, token in enumerate(args[1:]):
        if token == "--seed" and index + 1 < len(args[1:]):
            try:
                seed = int(args[1:][index + 1])
            except ValueError:
                raise CommandError(f"--seed expects a number, got {args[1:][index + 1]!r}") from None

    from rich.panel import Panel

    ctx.console.print()
    ctx.console.print(
        Panel(
            f"[bold]{scenario.name}[/bold] — {scenario.description}\n"
            f"Data: [bold]{scenario.provenance.value}[/bold] "
            f"({scenario.provenance.caution})\n"
            f"Demonstrates: {scenario.demonstrates}",
            title="[bold black on yellow] DEMO MODE — SYNTHETIC/CONTROLLED TEST DATA [/]",
            border_style="yellow",
        )
    )

    operational = getattr(ctx.settings, "postgres_dsn", "") or "sqlite:///alerts.db"
    try:
        outcome = run_demo(
            scenario,
            operational_dsn=operational,
            mode_state=_mode_state(ctx),
            workdir=Path(".demo") / scenario.name,
            console=ctx.console,
            seed=seed,
            allow_llm=allow_llm,
            results_dir=Path("results") / "demo",
        )
    except DemoRunError as exc:
        raise CommandError(str(exc)) from None

    _render_demo_outcome(ctx, outcome)


def _render_demo_outcome(ctx: CommandContext, outcome) -> None:
    from rich.panel import Panel
    from rich.table import Table

    table = Table(border_style="yellow", show_header=False)
    table.add_row("verdict", outcome.verdict or "-")
    table.add_row("alerts ingested", str(outcome.alerts_ingested))
    table.add_row("entity groups", str(outcome.incidents))
    table.add_row("proposed", ", ".join(outcome.actions_proposed) or "nothing")
    table.add_row("executed", ", ".join(outcome.actions_executed) or "nothing")
    table.add_row("rolled back", ", ".join(outcome.actions_rolled_back) or "nothing")
    table.add_row(
        "audit chain",
        "not applicable" if outcome.audit_chain_ok is None
        else ("verified" if outcome.audit_chain_ok else "[red]BROKEN[/red]"),
    )
    table.add_row("elapsed", f"{outcome.elapsed_seconds:.2f}s")
    ctx.console.print(table)

    for finding in outcome.findings:
        ctx.console.print(f"  [green]✓[/green] {finding}")
    for note in outcome.degraded:
        ctx.console.print(f"  [yellow]![/yellow] {note}")

    if outcome.failure:
        ctx.console.print(
            Panel(outcome.failure, title="[red]the demonstration did not hold[/red]",
                  border_style="red")
        )
    if outcome.results_file:
        ctx.console.print(f"  [dim]results written to {outcome.results_file}[/dim]")
    ctx.console.print(
        f"  [dim]{outcome.provenance.value} data in an isolated database; "
        f"nothing was written to the operational store[/dim]"
    )


def _demo_reset(ctx: CommandContext, args: Sequence[str]) -> None:
    """Clear demo data. Structurally cannot touch operational data."""
    from src.demo import DemoIsolationError, assert_isolated, demo_dsn

    operational = getattr(ctx.settings, "postgres_dsn", "") or "sqlite:///alerts.db"
    try:
        isolated = demo_dsn(operational)
        assert_isolated(operational, isolated)
    except DemoIsolationError as exc:
        raise CommandError(
            f"refusing to reset: {exc}. Operational data is never deleted by this command."
        ) from None

    from src.wazuh.storage import AlertRecord, AlertStore
    from sqlalchemy.orm import Session

    store = AlertStore(dsn=isolated)
    with Session(store.engine) as session:
        removed = session.query(AlertRecord).delete()
        session.commit()

    import shutil

    workdir = Path(".demo")
    if workdir.exists():
        shutil.rmtree(workdir, ignore_errors=True)

    ctx.console.print(
        f"[green]Reset {removed} demo alert(s)[/green] [dim]from {isolated}[/dim]"
    )
    ctx.console.print(
        f"  [dim]the operational database ({operational}) was not touched[/dim]"
    )


def cmd_mode(ctx: CommandContext, args: Sequence[str]) -> None:
    """Show the operating mode, or return to normal. Never switches silently."""
    from rich.panel import Panel

    from src.demo import OperatingMode, leave_demo_mode

    state = _mode_state(ctx)

    if args and args[0].lower() in ("normal", "--normal", "exit"):
        transition = leave_demo_mode(state)
        style = "green" if transition.changed else "dim"
        ctx.console.print(f"[{style}]{transition.detail}[/{style}]")
        return

    if args:
        raise CommandError(
            "Usage: mode   (to show)   or   mode normal   (to leave demo mode). "
            "Demo mode is entered by running a demonstration."
        )

    ctx.console.print(
        Panel(
            state.status_line(),
            title=f"[{state.mode.style}] {state.mode.label} [/]",
            border_style="yellow" if state.is_demo else "blue",
        )
    )
    if state.history:
        ctx.console.print("[bold]Mode history[/bold]")
        for entry in state.history[-6:]:
            ctx.console.print(f"  [dim]{entry}[/dim]")
    if state.mode is OperatingMode.NORMAL:
        ctx.console.print("[dim]Run `demo --list` to see the available demonstrations.[/dim]")


def _demo_registry(ctx: CommandContext):
    """Built once per session and cached on the context."""
    registry = getattr(ctx, "demo_registry", None)
    if registry is None:
        from src.demo import build_demo_registry

        registry = build_demo_registry()
        ctx.demo_registry = registry
    return registry


def _mode_state(ctx: CommandContext):
    state = getattr(ctx, "mode_state", None)
    if state is None:
        from src.demo import ModeState

        state = ModeState()
        ctx.mode_state = state
    return state


# ── Application ─────────────────────────────────────────────────────────────


def cmd_help(ctx: CommandContext, args: Sequence[str]) -> None:
    for line in ctx.registry.help_lines(args[0] if args else None):
        ctx.console.print(line)
    if not args:
        ctx.console.print()
        ctx.console.print("[bold]Or just ask in plain English:[/bold]")
        for example in (
            "what happened with the latest high severity alert?",
            "investigate it",
            "why was it classified as malicious?",
            "show me the current health of Heimdall",
        ):
            ctx.console.print(f"  [dim]{example}[/dim]")


def cmd_version(ctx: CommandContext, args: Sequence[str]) -> None:
    import platform
    import sys as _sys

    from rich.table import Table

    table = Table(border_style="blue", show_header=False)
    table.add_row("Heimdall-CLI", _heimdall_version())
    table.add_row("Python", _sys.version.split()[0])
    table.add_row("Platform", f"{platform.system()} {platform.release()}")
    table.add_row("Environment", getattr(ctx.settings, "agent_env", "unknown"))
    commit = _git_commit()
    if commit:
        table.add_row("Commit", commit)
    ctx.console.print(table)


def cmd_quit(ctx: CommandContext, args: Sequence[str]) -> None:
    """Ask the loop to shut down.

    Sets a flag rather than exiting here, so teardown happens in one place.
    """
    ctx.should_exit = True


def _heimdall_version() -> str:
    from pathlib import Path

    for candidate in ("release_notes_v1.0.0.md",):
        path = Path(__file__).resolve().parents[1] / candidate
        if path.exists():
            return candidate.removeprefix("release_notes_v").removesuffix(".md")
    return "unreleased"


def _git_commit() -> str:
    import subprocess

    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except Exception:  # noqa: BLE001 - a missing git is not an error here
        return ""


def _format_mapping(value: Any, indent: int = 0) -> str:
    """Render a nested dict readably, without dumping raw JSON at the analyst."""
    pad = "  " * indent
    if isinstance(value, dict):
        lines = []
        for key, inner in value.items():
            if isinstance(inner, (dict, list)) and inner:
                lines.append(f"{pad}[bold]{key}[/bold]:")
                lines.append(_format_mapping(inner, indent + 1))
            else:
                lines.append(f"{pad}[bold]{key}[/bold]: {inner}")
        return "\n".join(lines)
    if isinstance(value, list):
        return "\n".join(f"{pad}- {_format_mapping(item, indent + 1).lstrip()}" for item in value)
    return f"{pad}{value}"


# ── Registry ────────────────────────────────────────────────────────────────

_NEEDS_RESPONSE = {"approval_gate": "the response layer is not configured"}
_NEEDS_NODES = {"nodes": "the investigation pipeline is not configured"}
_NEEDS_RUNNER = {"runner": "the investigation graph is not configured"}


def build_command_registry() -> CommandRegistry:
    """Every command the REPL answers to."""
    registry = CommandRegistry()

    from agent.__main__ import ALERTS_USAGE

    registry.extend([
        Command(
            name="alerts", group="Alerts", handler=cmd_alerts,
            summary="List stored alerts, with filters and paging",
            usage="alerts [count|all] [filters]",
            detail=(
                f"Full usage:\n  {ALERTS_USAGE}\n\n"
                "Filters combine with AND. --severity takes a comma-separated list.\n"
                "--since takes a duration such as 1h, 30m or 7d, compared in UTC.\n"
                "The header always reports how many alerts matched, not how many are\n"
                "on screen, and 'alerts all' has no limit.\n\n"
                "Examples:\n"
                "  alerts 100\n"
                "  alerts --severity critical,high --since 24h\n"
                "  alerts --host web-01 --offset 50"
            ),
        ),
        Command(
            name="investigate", group="Investigation", handler=cmd_investigate,
            summary="Run the full investigation graph for an alert",
            usage="investigate <alertID> [--memory p] [--disk p]",
            detail=(
                "Runs ingest, detect, explain, reason, optional forensics and report.\n"
                "This is the expensive path: it spends a model call and may acquire\n"
                "evidence. Use `explain` for a cheap reading of one alert.\n\n"
                "--memory and --disk attach images for the forensics node."
            ),
            requires=("nodes", "runner"),
            requirement_reasons={**_NEEDS_NODES, **_NEEDS_RUNNER},
        ),
        Command(
            name="explain", group="Investigation", handler=cmd_explain,
            summary="Explain one alert in plain language, without investigating it",
            usage="explain <alertID> [--refresh]",
            detail=(
                "Answers what happened, why it was flagged, what the evidence is, what\n"
                "the severity means, whether it looks malicious, and what to check next.\n\n"
                "Every line is labelled with where it came from: (observed) is read from\n"
                "the alert and holds regardless of any model, (derived) is a detector's\n"
                "output, (model) is a language model's judgement and may be wrong.\n\n"
                "Prefers a stored investigation, then the reasoning service, then the\n"
                "evidence alone. --refresh skips the stored one. Never starts forensics."
            ),
        ),
        Command(
            name="forensics", group="Investigation", handler=cmd_forensics,
            summary="Show forensic findings recorded for an alert",
            usage="forensics <alertID>",
            detail=(
                "Reads what an investigation already collected. It does not acquire new\n"
                "evidence -- that needs `investigate <id> --memory <path>` or --disk,\n"
                "because touching an image should be an explicit request."
            ),
        ),
        Command(
            name="report", group="Investigation", handler=cmd_report,
            summary="Re-render the investigation report for an alert",
            usage="report <alertID>",
        ),
        Command(
            name="respond", group="Investigation", handler=cmd_respond,
            summary="Severity-driven response plan for an alert; executes nothing",
            usage="respond <alertID> [--recommend] [--dry-run]",
            detail=(
                "Shows what the workflow would do, by severity. Critical and high alerts\n"
                "get recommendations unprompted; medium needs --recommend; low produces\n"
                "none at all, which is deliberate rather than a gap.\n\n"
                "Each recommendation carries its ATT&CK (and where it genuinely applies,\n"
                "OWASP) reference, the evidence it rests on, what it would do, what that\n"
                "costs operationally, and whether a human must authorise it.\n\n"
                "Nothing here runs. Execution goes through `pending` and `approve`."
            ),
        ),
        Command(
            name="status", group="System", handler=cmd_status,
            summary="Ingestion, database and enrichment detail",
            usage="status",
        ),
        Command(
            name="health", group="System", handler=cmd_health,
            summary="One line per subsystem: ok, unavailable, or not configured",
            usage="health",
            detail=(
                "`status` describes the running pipeline. `health` answers the different\n"
                "question of what is working, which is what you want before concluding\n"
                "that Heimdall is broken."
            ),
        ),
        Command(
            name="models", group="System", handler=cmd_models,
            summary="Configured models and whether they loaded",
            usage="models",
        ),
        Command(
            name="sources", group="System", handler=cmd_sources,
            summary="Telemetry sources and how many alerts each has delivered",
            usage="sources",
            detail=(
                "Derived from what is stored, not from configuration -- a configured\n"
                "source that has delivered nothing shows up here by being absent."
            ),
        ),
        Command(
            name="watch", group="System", handler=cmd_watch, aliases=("monitor",),
            summary="Live ingestion and newest alerts, until Ctrl+C",
            usage="watch [refresh-seconds]",
            detail=(
                "Ctrl+C returns to the prompt; it does not exit the application.\n"
                "`quit` remains the only way out.\n\n"
                "New alerts appear here on their own -- `alerts` stays a manual\n"
                "historical query and is not needed to refresh anything."
            ),
        ),
        Command(
            name="ingest", group="System", handler=cmd_ingest,
            summary="Manually ingest alerts from a file, or one mock alert",
            usage="ingest <file|mock>",
            detail="Continuous polling runs on its own; this is for a one-off file.",
        ),
        Command(
            name="pending", group="System", handler=cmd_pending,
            summary="Containment actions waiting for your approval",
            usage="pending",
            requires=("approval_gate",), requirement_reasons=_NEEDS_RESPONSE,
        ),
        Command(
            name="approve", group="System", handler=cmd_approve,
            summary="Approve and execute a pending action",
            usage="approve <request_id> [reason]",
            detail="An id prefix is enough. The decision is recorded against your identity.",
            requires=("approval_gate",), requirement_reasons=_NEEDS_RESPONSE,
        ),
        Command(
            name="reject", group="System", handler=cmd_reject,
            summary="Refuse a pending action; nothing is executed",
            usage="reject <request_id> [reason]",
            requires=("approval_gate",), requirement_reasons=_NEEDS_RESPONSE,
        ),
        Command(
            name="audit", group="System", handler=cmd_audit,
            summary="Decision trail; 'audit verify' checks the hash chain",
            usage="audit [alertID|verify]",
            requires=("approval_gate",), requirement_reasons=_NEEDS_RESPONSE,
        ),
        Command(
            name="demo", group="Demonstration", handler=cmd_demo,
            summary="List, run or reset demonstrations",
            usage="demo [--list | <name> | --reset]",
            detail=(
                "demo --list        every registered scenario, with its data provenance,\n"
                "                   expected severity, dependencies and duration\n"
                "demo <name>        run one through the real pipeline, in an isolated\n"
                "                   database, returning to normal mode afterwards\n"
                "demo --reset       clear demo data; it cannot touch operational data\n\n"
                "Options: --live uses a reachable model instead of the deterministic\n"
                "stand-in; --seed <n> changes the scenario seed.\n\n"
                "Every scenario uses synthetic data unless its provenance says otherwise,\n"
                "and nothing a demonstration writes reaches the operational store."
            ),
        ),
        Command(
            name="mode", group="Demonstration", handler=cmd_mode,
            summary="Show the operating mode, or return to normal",
            usage="mode [normal]",
            detail=(
                "NORMAL MODE operates on configured telemetry and the operational\n"
                "database. DEMO MODE runs repeatable scenarios on synthetic data in an\n"
                "isolated database.\n\n"
                "The mode is never switched implicitly. `demo <name>` enters it for the\n"
                "duration of that run and returns to normal afterwards; `mode normal`\n"
                "leaves it explicitly."
            ),
        ),
        Command(
            name="help", group="Application", handler=cmd_help,
            summary="List commands, or explain one",
            usage="help [command]",
        ),
        Command(
            name="version", group="Application", handler=cmd_version,
            summary="Version, Python, platform and commit",
            usage="version",
        ),
        Command(
            name="quit", group="Application", handler=cmd_quit, aliases=("exit",),
            summary="Shut down the agent and its background workers",
            usage="quit",
        ),
    ])
    return registry
