#!/usr/bin/env python3
"""End-to-end attack demo: alert to containment and back (#123, TG#8).

Two attack scenarios and one benign control, each as a single command:

    .venv/bin/python scripts/run_attack_demo.py phishing
    .venv/bin/python scripts/run_attack_demo.py apt
    .venv/bin/python scripts/run_attack_demo.py benign
    .venv/bin/python scripts/run_attack_demo.py all --auto-approve

Each attack run walks ten stages -- ingest, detect, correlate, explain,
triage, map to ATT&CK, recommend, approve, execute, audit, roll back -- and
prints the elapsed time for each, plus this run's measured MTTD and MTTR.

``--auto-approve`` answers the approval prompt for a recording. Without it the
run stops and waits for a person, which is the point of the approval gate and
the most important thing to show live.

The benign run is the control. It uses the phishing scenario's own
benign-lookalike events -- activity built to look suspicious and labelled
benign -- and the run is a success when nothing is contained.

What is real here and what is not: detection runs the trained CNN/LSTM,
correlation, the approval gate, the hash-chained audit log and the rollback are
the production code paths, and containment goes to ``SimulatedBackend`` so a
demo cannot touch a real firewall. Triage uses a live Ollama when one is
reachable and a documented stand-in otherwise -- the stand-in is announced on
screen every time, because a demo that quietly fakes the reasoning step is
worse than one that skips it.

Timings are wall-clock from this run, on this machine. In manual mode MTTR
includes however long the operator took to decide, which is honest: that delay
is real in production too.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rich.console import Console  # noqa: E402
from rich.panel import Panel  # noqa: E402
from rich.table import Table  # noqa: E402

from scripts.run_comparison import build_scenario_stream  # noqa: E402
from src.evaluation.comparison import EntityCorrelator, Stream  # noqa: E402
from src.models.response_action import ActionType, RecommendedAction, RiskTier  # noqa: E402
from src.models.triage_result import TriageVerdict  # noqa: E402

logger = logging.getLogger("attack_demo")

#: ``record=True`` keeps every rendered line so ``--transcript`` can write the
#: run out afterwards. A saved transcript is the fallback when a live demo
#: fails: it can be shown as-is, and it is diffable, unlike a video.
console = Console(record=True)

SCENARIOS = {
    "phishing": {
        "generator": "phishing-credential",
        "title": "Phishing-led credential compromise",
        "story": (
            "A spearphishing link harvests an employee's credentials; the attacker signs in "
            "with them, moves laterally over SMB and stages an archive for exfiltration."
        ),
    },
    "apt": {
        "generator": "apt-intrusion",
        "title": "APT intrusion with lateral movement",
        "story": (
            "Brute force gets an account, privilege escalation follows, then lateral movement "
            "across the estate and data exfiltration to external infrastructure."
        ),
    },
}

BENIGN_TITLE = "Benign lookalike (control)"
BENIGN_STORY = (
    "Real activity that resembles the attack: an out-of-hours login from a known device, a "
    "bulk file read by a backup service, a password reset. Nothing here should be contained."
)

#: Default seed. Fixed so a rehearsal and the live run show the same thing.
DEFAULT_SEED = 7


# ── Stage bookkeeping ───────────────────────────────────────────────────────


@dataclass
class Stage:
    """One step of the walkthrough, with what it did and how long it took."""

    name: str
    status: str  # ok | skipped | degraded | refused
    detail: str
    elapsed_s: float

    @property
    def mark(self) -> str:
        return {
            "ok": "[green]ok[/green]",
            "degraded": "[yellow]degraded[/yellow]",
            "skipped": "[dim]skipped[/dim]",
            "refused": "[cyan]refused[/cyan]",
        }.get(self.status, self.status)


@dataclass
class DemoResult:
    """Everything one scenario run established."""

    scenario: str
    title: str
    stages: list[Stage] = field(default_factory=list)
    alerts_ingested: int = 0
    alerts_escalated: int = 0
    incidents: int = 0
    escalated: bool = False
    verdict: str = ""
    triage_source: str = ""
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    proposed: list[str] = field(default_factory=list)
    contained: list[str] = field(default_factory=list)
    rolled_back: list[str] = field(default_factory=list)
    audit_lines: list[str] = field(default_factory=list)
    chain_ok: bool = False
    detection_detail: dict[str, Any] = field(default_factory=dict)
    mttd_seconds: Optional[float] = None
    mttr_seconds: Optional[float] = None
    recovery_seconds: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "title": self.title,
            "alerts_ingested": self.alerts_ingested,
            "alerts_escalated": self.alerts_escalated,
            "incidents": self.incidents,
            "escalated": self.escalated,
            "verdict": self.verdict,
            "triage_source": self.triage_source,
            "mitre": {"tactics": self.mitre_tactics, "techniques": self.mitre_techniques},
            "proposed_actions": self.proposed,
            "contained": self.contained,
            "rolled_back": self.rolled_back,
            "chain_verified": self.chain_ok,
            "detection": self.detection_detail,
            "mttd_seconds": self.mttd_seconds,
            "mttr_seconds": self.mttr_seconds,
            "time_to_recovery_seconds": self.recovery_seconds,
            "stages": [
                {"name": s.name, "status": s.status, "detail": s.detail, "elapsed_s": s.elapsed_s}
                for s in self.stages
            ],
        }


class _Timer:
    """Times a stage and records it, whatever the outcome."""

    def __init__(self, result: DemoResult, name: str) -> None:
        self.result = result
        self.name = name
        self.status = "ok"
        self.detail = ""

    def __enter__(self) -> "_Timer":
        self.started = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        elapsed = time.perf_counter() - self.started
        if exc is not None:
            self.status, self.detail = "degraded", f"{type(exc).__name__}: {exc}"
        stage = Stage(self.name, self.status, self.detail, elapsed)
        self.result.stages.append(stage)
        # Printed once, on completion: a carriage-return progress line does not
        # overwrite cleanly through rich's renderer and ends up doubled.
        console.print(
            f"  [bold]{self.name:<28}[/bold] {stage.mark} [dim]{elapsed:6.2f}s[/dim]  {self.detail}"
        )
        # A degraded stage is reported, not fatal: the demo should keep going
        # and show what it could do, rather than dying in front of an audience.
        return exc is not None


# ── Collaborators, each optional ────────────────────────────────────────────


def build_detection_service() -> tuple[Any, str]:
    """The real detection service, or a reason it is unavailable."""
    try:
        from src.detection.lstm_detector import LSTMDetector
        from src.detection.service import DetectionService

        lstm = LSTMDetector()
        lstm._ensure_loaded()
        return DetectionService(lstm_detector=lstm), ""
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


def build_triager(model: str = "", *, allow_live: bool = True) -> tuple[Any, str, str]:
    """A live triager when Ollama answers, else a reason it is not used."""
    if not allow_live:
        return None, "", "live triage disabled with --no-llm"
    try:
        from src.config.settings import get_settings
        from src.reasoning.llm_client import LLMClient
        from src.reasoning.triage import AlertTriager

        settings = get_settings()
        host = getattr(settings, "ollama_host", "http://localhost:11434")
        if not _ollama_reachable(host):
            return None, "", f"no Ollama answered at {host}"
        chosen = model or getattr(settings, "llm_primary_model", "") or "phi4-mini"
        timeout = float(getattr(settings, "llm_request_timeout", 60.0) or 60.0)
        client = LLMClient(host=host, timeout=timeout, max_retries=0)
        return AlertTriager(llm_client=client, model=chosen), chosen, ""
    except Exception as exc:  # noqa: BLE001
        return None, "", f"{type(exc).__name__}: {exc}"


def _ollama_reachable(host: str, timeout: float = 1.5) -> bool:
    """Whether an Ollama instance is listening.

    A TCP connect rather than a generation: this only decides whether to use
    the live model or announce the stand-in, and the demo must not spend a
    model call finding out.
    """
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(host if "://" in host else f"http://{host}")
    try:
        with socket.create_connection(
            (parsed.hostname or "127.0.0.1", parsed.port or 11434), timeout=timeout
        ):
            return True
    except OSError:
        return False


def build_gate(workdir: Path, tag: str):
    """A real approval gate over a simulated containment backend."""
    from src.response.actions import ResponseExecutor
    from src.response.approval import ApprovalGate, ApprovalStore
    from src.response.audit import AuditLog
    from src.response.backend import SimulatedBackend

    return ApprovalGate(
        executor=ResponseExecutor(
            backend=SimulatedBackend(dsn=f"sqlite:///{workdir / f'{tag}-state.db'}")
        ),
        store=ApprovalStore(f"sqlite:///{workdir / f'{tag}-approvals.db'}"),
        audit=AuditLog(f"sqlite:///{workdir / f'{tag}-audit.db'}"),
    )


# ── Triage ──────────────────────────────────────────────────────────────────


@dataclass
class Verdict:
    """The triage outcome the rest of the demo acts on."""

    final_verdict: TriageVerdict
    confidence: float
    needs_review: bool
    source: str
    reasoning: list[str] = field(default_factory=list)


#: Stand-in triage rule, used when no live model is reachable. Announced on
#: screen every time it is used. It is a severity-and-tactic rule, not the
#: reasoning path, and the demo says so rather than implying an LLM ran.
STANDIN_LEVEL_FLOOR = 10


def standin_triage(alerts: Sequence[Any]) -> Verdict:
    serious = [a for a in alerts if (a.severity_raw or 0) >= STANDIN_LEVEL_FLOOR and a.mitre_tactics]
    if not serious:
        return Verdict(
            TriageVerdict.MONITOR, 0.55, False, "stand-in",
            ["no alert reached the stand-in's severity and ATT&CK-tactic threshold"],
        )
    return Verdict(
        TriageVerdict.ESCALATE, 0.82, False, "stand-in",
        [
            f"{len(serious)} alert(s) at level >= {STANDIN_LEVEL_FLOOR} carrying ATT&CK tactics",
            "multi-stage activity on shared entities",
        ],
    )


def live_triage(triager: Any, alert: Any, model: str) -> Verdict:
    from src.reasoning.context_window import CorrelationContext
    from src.reasoning.decision_policy import resolve_triage

    context = CorrelationContext(
        alert_id=alert.id, related_alerts=[], summary_text="(demo)", token_estimate=0, truncated=False
    )
    result = triager.triage(alert, context)
    decision = resolve_triage(result)
    return Verdict(
        decision.final_verdict,
        float(decision.confidence or result.confidence or 0.0),
        bool(decision.needs_review),
        f"live:{model}",
        list(result.reasoning_steps or [])[:4],
    )


# ── MITRE ───────────────────────────────────────────────────────────────────


def map_to_attack(alerts: Sequence[Any]) -> tuple[list[str], list[str], list[str]]:
    """Tactics, techniques and the kill-chain summary for the incident."""
    from src.mitre import kill_chain_summary, sort_tactics, validate_techniques

    tactic_names: set[str] = set()
    raw_techniques: list[str] = []
    for alert in alerts:
        tactic_names.update(str(t) for t in (alert.mitre_tactics or []))
        raw_techniques.extend(str(t) for t in (alert.mitre_techniques or []))

    from src.evaluation.comparison import _tactic_ids

    tactics = sort_tactics(_tactic_ids(sorted(tactic_names)))
    accepted, _rejected = validate_techniques(raw_techniques)
    return tactics, sorted(set(accepted)), kill_chain_summary(tactics)


# ── The walkthrough ─────────────────────────────────────────────────────────


def run_scenario(
    key: str,
    *,
    workdir: Path,
    seed: int,
    auto_approve: bool,
    detection: Any,
    detection_reason: str,
    triager: Any,
    triage_model: str,
    triage_reason: str,
    noise: int,
    explain: bool,
) -> DemoResult:
    """One scenario, alert to containment and back."""
    benign = key == "benign"
    spec = SCENARIOS.get(key)
    title = BENIGN_TITLE if benign else spec["title"]
    story = BENIGN_STORY if benign else spec["story"]

    result = DemoResult(scenario=key, title=title)
    console.print()
    console.print(Panel(story, title=f"[bold]{title}[/bold]", border_style="blue"))

    # The clock for MTTD starts when the first alert reaches the pipeline, so
    # the figure covers everything Heimdall does before an analyst is told:
    # ingest, detect, correlate and triage.
    first_observed = time.perf_counter()

    # 1 ── ingest ------------------------------------------------------
    generator = "phishing-credential" if benign else spec["generator"]
    with _Timer(result, "ingest") as stage:
        stream, _feed = build_scenario_stream(generator, seed, noise=noise, num_hosts=25)
        if benign:
            # The control: the scenario's own lookalikes plus background noise,
            # with every malicious event removed.
            stream = Stream(
                name="benign",
                seed=seed,
                events=[event for event in stream.events if not event.malicious],
            )
        alerts = stream.alerts
        result.alerts_ingested = len(alerts)
        stage.detail = f"{len(alerts)} alerts from the {generator} generator (seed {seed})"

    # 2 ── correlate ---------------------------------------------------
    # Before detection, deliberately. The LSTM scores a *sequence*, and the
    # sequence worth scoring is the correlated incident -- not a per-host
    # buffer that never fills because the attack touched twelve hosts once
    # each. Grouping first is what gives the detector something to work on.
    with _Timer(result, "correlate") as stage:
        correlator = EntityCorrelator(window_seconds=3600)
        for alert in alerts:
            correlator.add(alert)
        incidents = sorted(correlator.incidents, key=lambda i: len(i.alert_ids), reverse=True)
        result.incidents = len(incidents)
        largest = incidents[0] if incidents else None
        result.alerts_escalated = len(largest.alert_ids) if largest else 0
        # Background noise on unrelated hosts legitimately forms its own small
        # groups; the attack is the one that pulled many alerts together. Said
        # explicitly, because "13 incidents" on screen otherwise reads as a
        # correlation failure when it is the opposite.
        subject = "the control's largest group" if benign else "the attack"
        stage.detail = (
            f"{len(alerts)} alerts → {len(incidents)} entity groups; {subject} is one "
            f"incident of {result.alerts_escalated} alerts, the rest are background "
            f"singletons"
        )

    incident_order = {alert_id: i for i, alert_id in enumerate(largest.alert_ids)} if largest else {}
    incident_alerts = (
        sorted(
            (a for a in alerts if a.id in incident_order),
            key=lambda a: incident_order[a.id],
        )
        if largest
        else list(alerts)
    )

    # 3 ── detect ------------------------------------------------------
    with _Timer(result, "detect") as stage:
        if detection is None:
            stage.status, stage.detail = "skipped", detection_reason
        else:
            classified = 0
            flagged = 0
            window = 0
            mapping: dict[str, Any] = {}
            for alert in incident_alerts:
                outcome = detection.ingest_alert(alert)
                window = max(window, outcome.buffer_depth)
                mapping = outcome.lstm_mapping or mapping
                if outcome.has_result():
                    classified += 1
                    primary = outcome.primary()
                    predicted = str(getattr(primary, "predicted_class", "") or "")
                    if predicted.strip().lower() not in ("", "benign"):
                        flagged += 1
            result.detection_detail = dict(mapping)
            if classified:
                stage.detail = (
                    f"{classified} of {len(incident_alerts)} incident alerts classified by the "
                    f"LSTM, {flagged} as non-benign"
                )
            elif str(mapping.get("mapping_status", "")) == "unsupported":
                # Worth showing, not hiding. The LSTM was trained on NSL-KDD
                # network-flow features; a Wazuh log alert carries almost none
                # of them. The schema gate from #134 refuses to classify rather
                # than producing a verdict from 1 feature in 41, and a demo
                # that glossed over that would be advertising a capability the
                # system is deliberately declining to claim.
                stage.status = "refused"
                stage.detail = (
                    f"schema gate declined: {float(mapping.get('coverage', 0.0)):.1%} of the "
                    f"{mapping.get('schema_id', 'detector')} features present, below the "
                    f"{float(mapping.get('min_coverage', 0.9)):.0%} minimum. The sequence model "
                    f"needs network-flow features this alert source does not carry."
                )
            else:
                stage.status = "degraded"
                stage.detail = (
                    f"no sequence verdict: the window reached {window} of the 20 it needs "
                    f"across this incident's {len(incident_alerts)} alerts"
                )

    # 4 ── explain -----------------------------------------------------
    with _Timer(result, "explain") as stage:
        if not explain:
            stage.status, stage.detail = "skipped", "disabled with --no-explain"
        elif detection is None:
            stage.status, stage.detail = "skipped", detection_reason
        else:
            explained = detection.ingest_alert(incident_alerts[-1], explain=True)
            _ = explained.buffer_depth
            primary = explained.primary()
            attributions = getattr(primary, "feature_attributions", None) or []
            if attributions:
                top = ", ".join(
                    f"{a.feature_name} ({a.attribution:+.3f})" for a in list(attributions)[:3]
                )
                stage.detail = f"top features: {top}"
            else:
                stage.status = "degraded"
                stage.detail = "the detector returned no attributions for this alert"

    # 5 ── triage ------------------------------------------------------
    with _Timer(result, "triage") as stage:
        if triager is not None:
            verdict = live_triage(triager, incident_alerts[-1], triage_model)
        else:
            verdict = standin_triage(incident_alerts)
            stage.status = "degraded"
        result.verdict = verdict.final_verdict.value
        result.triage_source = verdict.source
        result.escalated = verdict.final_verdict is TriageVerdict.ESCALATE
        stage.detail = (
            f"verdict [bold]{verdict.final_verdict.value}[/bold] at {verdict.confidence:.0%} "
            f"via {verdict.source}"
            + ("  [yellow](stand-in, not the LLM reasoning path)[/yellow]" if triager is None else "")
        )

    # 6 ── map to ATT&CK -----------------------------------------------
    with _Timer(result, "map to ATT&CK") as stage:
        tactics, techniques, chain = map_to_attack(incident_alerts)
        result.mitre_tactics, result.mitre_techniques = tactics, techniques
        stage.detail = (
            " -> ".join(chain) + f"  ({len(techniques)} technique(s))"
            if chain
            else "nothing mappable on these alerts"
        )

    # 7 ── recommend ---------------------------------------------------
    gate = build_gate(workdir, key)
    with _Timer(result, "recommend") as stage:
        if not result.escalated:
            stage.status = "refused"
            stage.detail = (
                f"verdict is {result.verdict}; containment is only proposed for escalate"
            )
            proposals: list[RecommendedAction] = []
        else:
            proposals = propose(incident_alerts, verdict, tactics, techniques)
            result.proposed = [f"{p.action.value} {p.target}" for p in proposals]
            stage.detail = "; ".join(result.proposed) or "nothing to contain on these alerts"

    if not result.escalated:
        _print_benign_outcome(result, gate)
        return result

    # 8 ── approve and 9 ── execute ------------------------------------
    detected_at = time.perf_counter()
    result.mttd_seconds = detected_at - first_observed

    submitted = []
    with _Timer(result, "submit to the approval gate") as stage:
        for proposal in proposals:
            submitted.append((proposal, gate.submit(
                proposal, investigation_id=f"DEMO-{key}", alert_id=incident_alerts[-1].id
            )))
        waiting = [p for p, o in submitted if o.awaiting_approval]
        ran = [p for p, o in submitted if o.executed]
        stage.detail = (
            f"{len(ran)} auto-approved under policy, {len(waiting)} waiting for a human"
        )

    for proposal, outcome in submitted:
        if outcome.executed and outcome.result is not None:
            result.contained.append(f"{proposal.action.value} {proposal.target}")

    pending = [(p, o) for p, o in submitted if o.awaiting_approval]
    if pending:
        _print_approval_request(pending)
        with _Timer(result, "human approval") as stage:
            decided = 0
            for proposal, outcome in pending:
                approved = auto_approve or _ask(proposal)
                if approved:
                    decision = gate.approve(
                        outcome.request.id,
                        actor="demo-operator" if not auto_approve else "auto-approve-flag",
                        reason="approved during the end-to-end demo",
                    )
                    if decision.executed:
                        result.contained.append(f"{proposal.action.value} {proposal.target}")
                    decided += 1
                else:
                    gate.reject(
                        outcome.request.id, actor="demo-operator", reason="declined during the demo"
                    )
            stage.detail = (
                f"{decided}/{len(pending)} approved"
                + ("  [dim](--auto-approve)[/dim]" if auto_approve else "  (answered live)")
            )

    if result.contained:
        result.mttr_seconds = time.perf_counter() - detected_at

    # 10 ── audit ------------------------------------------------------
    with _Timer(result, "audit trail") as stage:
        result.audit_lines = gate.audit.render(investigation_id=f"DEMO-{key}")
        verification = gate.audit.verify()
        result.chain_ok = verification.ok
        stage.detail = f"{gate.audit.count()} decisions recorded; {verification.summary()}"

    # 11 ── roll back --------------------------------------------------
    with _Timer(result, "roll back") as stage:
        active = gate.executor.backend.active()
        for proposal, outcome in submitted:
            if gate.audit.has_approval(outcome.request.id):
                reverted = gate.rollback(outcome.request.id, actor="demo-operator")
                if reverted.executed or reverted.status.value in ("succeeded", "noop"):
                    result.rolled_back.append(f"{proposal.action.value} {proposal.target}")
        remaining = gate.executor.backend.active()
        result.recovery_seconds = (
            time.perf_counter() - detected_at if result.mttr_seconds is not None else None
        )
        stage.detail = (
            f"{len(active)} containment(s) withdrawn, {len(remaining)} still in force"
        )

    _print_outcome(result, gate)
    return result


def propose(
    alerts: Sequence[Any], verdict: Verdict, tactics: list[str], techniques: list[str]
) -> list[RecommendedAction]:
    """Containment for the incident, through the shipped recommender."""
    from src.response.recommend import recommend_actions

    # The most recent alert in the incident is the one acted on: it carries the
    # latest stage of the attack, which is what containment has to stop.
    alert = alerts[-1]
    proposals = recommend_actions(
        {
            "id": alert.id,
            "source_ip": alert.source_ip,
            "dest_ip": alert.dest_ip,
            "agent_name": alert.agent_name,
            "agent_id": alert.agent_id,
            "user": alert.user,
            "severity": alert.severity.value if alert.severity else None,
            "rule_description": alert.rule_description,
            "mitre_tactics": tactics,
            "mitre_techniques": techniques,
        },
        verdict,
        guard_flagged=verdict.needs_review,
    )
    # Deduplicate on (verb, target): several alerts in one incident often name
    # the same host, and proposing the same containment twice is noise.
    seen: set[tuple[str, str]] = set()
    unique: list[RecommendedAction] = []
    for proposal in proposals:
        key = (proposal.action.value, proposal.target)
        if key not in seen:
            seen.add(key)
            unique.append(proposal)
    return unique


# ── Terminal output ─────────────────────────────────────────────────────────


def _print_approval_request(pending: list[tuple[RecommendedAction, Any]]) -> None:
    table = Table(title="Waiting for a human", title_style="bold yellow", border_style="yellow")
    table.add_column("action")
    table.add_column("target")
    table.add_column("tier")
    table.add_column("why it needs you")
    for proposal, _outcome in pending:
        table.add_row(
            proposal.action.value,
            proposal.target,
            proposal.risk_tier.value,
            "; ".join(proposal.approval_reasons) or f"{proposal.risk_tier.value} risk tier",
        )
    console.print()
    console.print(table)


def _ask(proposal: RecommendedAction) -> bool:
    """Ask the operator. Anything other than an explicit yes is a no."""
    console.print(
        f"  [bold yellow]approve[/bold yellow] {proposal.action.value} "
        f"[bold]{proposal.target}[/bold]? [dim](y/N)[/dim] ",
        end="",
    )
    try:
        answer = input().strip().lower()
    except EOFError:
        console.print("[dim]no input available; treating as declined[/dim]")
        return False
    return answer in ("y", "yes")


def _print_benign_outcome(result: DemoResult, gate: Any) -> None:
    console.print()
    body = (
        f"Verdict: [bold]{result.verdict}[/bold] via {result.triage_source}\n"
        f"Alerts ingested: {result.alerts_ingested}\n"
        f"Containment proposed: [bold green]none[/bold green]\n"
        f"Containment executed: [bold green]none[/bold green]\n"
        f"Decisions in the audit log: {gate.audit.count()}"
    )
    console.print(
        Panel(
            body,
            title="[bold green]Control run: nothing was contained[/bold green]",
            border_style="green",
        )
    )
    console.print(
        "  [dim]This is the result that matters for false alarms: activity built to look "
        "suspicious did not trigger a response.[/dim]"
    )


def _print_outcome(result: DemoResult, gate: Any) -> None:
    console.print()
    table = Table(title="This run, measured", title_style="bold", border_style="cyan")
    table.add_column("metric")
    table.add_column("value", justify="right")
    table.add_row("alerts ingested", str(result.alerts_ingested))
    table.add_row("alerts correlated into the attack incident", str(result.alerts_escalated))
    table.add_row("entity groups across the whole stream", str(result.incidents))
    table.add_row("MTTD (first alert ingested → incident detected)", _secs(result.mttd_seconds))
    table.add_row("MTTR (detected → containment executed)", _secs(result.mttr_seconds))
    table.add_row("time to recovery (detected → rolled back)", _secs(result.recovery_seconds))
    console.print(table)

    console.print()
    console.print("[bold]Audit trail[/bold]")
    for line in result.audit_lines:
        console.print(f"[dim]{line}[/dim]")
    console.print(
        f"  chain: {'[green]verified[/green]' if result.chain_ok else '[red]BROKEN[/red]'}"
    )

    console.print()
    console.print(
        Panel(
            f"Contained: [bold]{', '.join(result.contained) or 'nothing'}[/bold]\n"
            f"Rolled back: [bold]{', '.join(result.rolled_back) or 'nothing'}[/bold]\n"
            f"Still in force: "
            f"[bold]{len(gate.executor.backend.active())}[/bold]",
            title="[bold]Containment and recovery[/bold]",
            border_style="cyan",
        )
    )
    console.print(
        "  [dim]Timings are wall-clock from this run. MTTR includes the operator's own "
        "decision time, which is real in production too.[/dim]"
    )


def _secs(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value:.2f}s"


# ── Entry point ─────────────────────────────────────────────────────────────


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "scenario", nargs="?", default="all",
        choices=["phishing", "apt", "benign", "all"],
        help="which run to perform (default: all three, in order)",
    )
    parser.add_argument(
        "--auto-approve", action="store_true",
        help="answer the approval prompt automatically, for a recording",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="scenario seed")
    parser.add_argument("--noise", type=int, default=40, help="background benign events per run")
    parser.add_argument("--model", default="", help="model tag for live triage")
    parser.add_argument(
        "--no-llm", action="store_true",
        help=(
            "force the stand-in triage rule instead of a live model: fast and deterministic, "
            "for a rehearsal or a test"
        ),
    )
    parser.add_argument(
        "--no-explain", action="store_true",
        help="skip the SHAP/LIME stage, which is the slowest",
    )
    parser.add_argument("--json", type=Path, help="also write the run summary here")
    parser.add_argument(
        "--transcript", type=Path,
        help=(
            "save the terminal output to this file, as a fallback to show if a live demo "
            "fails (.html keeps the colour, anything else is plain text)"
        ),
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.ERROR,
        format="%(levelname)s %(name)s: %(message)s",
    )
    if not args.verbose:
        # The gate logs each decision at INFO and blocked attempts at ERROR;
        # both are shown on screen already and would clutter the walkthrough.
        logging.getLogger("src.response.approval").setLevel(logging.CRITICAL)

    order = ["phishing", "apt", "benign"] if args.scenario == "all" else [args.scenario]

    console.print()
    console.print(
        Panel(
            "Detection, correlation, the approval gate, the hash-chained audit log and the\n"
            "rollback are the production code paths. Containment goes to the simulated\n"
            "backend, so nothing here can touch a real firewall.",
            title="[bold]Heimdall — alert to containment[/bold]",
            border_style="magenta",
        )
    )

    detection, detection_reason = build_detection_service()
    if detection is None:
        console.print(f"  [yellow]detection unavailable:[/yellow] {detection_reason}")
    triager, triage_model, triage_reason = build_triager(args.model, allow_live=not args.no_llm)
    if triager is None:
        console.print(
            f"  [yellow]triage stand-in in use:[/yellow] {triage_reason}. "
            "The verdict below is a severity-and-tactic rule, not the LLM reasoning path."
        )
    else:
        console.print(f"  [green]live triage:[/green] {triage_model}")

    results: list[DemoResult] = []
    with tempfile.TemporaryDirectory(prefix="heimdall-demo-") as tmp:
        workdir = Path(tmp)
        for key in order:
            results.append(
                run_scenario(
                    key,
                    workdir=workdir,
                    seed=args.seed,
                    auto_approve=args.auto_approve,
                    detection=detection,
                    detection_reason=detection_reason,
                    triager=triager,
                    triage_model=triage_model,
                    triage_reason=triage_reason,
                    noise=args.noise,
                    explain=not args.no_explain,
                )
            )

    if len(results) > 1:
        _print_summary(results)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(
                {
                    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                    "seed": args.seed,
                    "auto_approve": args.auto_approve,
                    "triage_source": results[0].triage_source if results else "",
                    "runs": [r.to_dict() for r in results],
                },
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )
        console.print(f"\n[dim]wrote {args.json}[/dim]")

    if args.transcript:
        args.transcript.parent.mkdir(parents=True, exist_ok=True)
        if args.transcript.suffix.lower() in (".html", ".htm"):
            args.transcript.write_text(console.export_html(), encoding="utf-8")
        else:
            args.transcript.write_text(console.export_text(), encoding="utf-8")
        console.print(f"[dim]wrote {args.transcript}[/dim]")

    # An attack run that contained nothing, or a control run that contained
    # something, is a failed demo and should say so in the exit code.
    for result in results:
        if result.scenario == "benign" and result.contained:
            console.print("[red]the control run contained something; that is a failure[/red]")
            return 1
        if result.scenario != "benign" and not result.contained:
            console.print(f"[red]{result.scenario} ended without containment[/red]")
            return 1
    return 0


def _print_summary(results: list[DemoResult]) -> None:
    table = Table(title="All runs", title_style="bold", border_style="magenta")
    table.add_column("run")
    table.add_column("verdict")
    table.add_column("incidents", justify="right")
    table.add_column("contained")
    table.add_column("MTTD", justify="right")
    table.add_column("MTTR", justify="right")
    table.add_column("chain")
    for result in results:
        table.add_row(
            result.scenario,
            result.verdict,
            str(result.incidents),
            ", ".join(result.contained) or "[green]nothing[/green]",
            _secs(result.mttd_seconds),
            _secs(result.mttr_seconds),
            "[green]ok[/green]" if result.chain_ok else ("[dim]n/a[/dim]" if not result.audit_lines else "[red]broken[/red]"),
        )
    console.print()
    console.print(table)


if __name__ == "__main__":
    raise SystemExit(main())
