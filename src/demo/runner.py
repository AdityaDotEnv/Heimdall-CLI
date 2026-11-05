"""Running a demonstration through the real pipeline (issue #152, QoL#1).

The issue asks that demos exercise the actual application wherever possible, and
that is the part worth getting right: a demo with its own parallel code path
demonstrates the demo, not the product. So a scenario here ingests through the
production alert store, correlates with the production correlator, and goes
through the production approval gate and audit log.

What is *not* production is the destination. Every write goes to the isolated
demo database (:func:`src.demo.mode.demo_dsn`), and
:func:`src.demo.mode.assert_isolated` is called before anything is written --
so a misconfiguration fails loudly rather than putting synthetic alerts in the
operational store.

Three safeguards the issue names, implemented rather than intended:

* **No disruptive remediation runs automatically.** The demo uses
  ``SimulatedBackend`` and the approval gate's normal rules; a HIGH-tier action
  waits for a decision exactly as it would in production, and the demo answers
  it explicitly rather than by widening policy.
* **Dependencies are reported before execution begins**, not discovered
  halfway.
* **Failures are reported as outcomes**, with what did and did not happen.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from src.demo.mode import DataProvenance, ModeState, assert_isolated, demo_dsn, demo_source
from src.demo.registry import DemoScenario

logger = logging.getLogger(__name__)


@dataclass
class DemoContext:
    """What a scenario handler is given."""

    scenario: DemoScenario
    #: Isolated database for this run.
    demo_dsn: str
    operational_dsn: str
    workdir: Path
    console: Any = None
    #: Fixed, so a scenario is reproducible.
    seed: int = 7
    #: Whether a live model may be used. False keeps the run deterministic.
    allow_llm: bool = False
    notes: list[str] = field(default_factory=list)

    def say(self, message: str) -> None:
        self.notes.append(message)
        if self.console is not None:
            self.console.print(f"  {message}")

    def alert_source(self) -> str:
        return demo_source(self.scenario.name)


@dataclass
class DemoOutcome:
    """What a demonstration actually did."""

    scenario: str
    succeeded: bool
    provenance: DataProvenance
    started_at: datetime
    elapsed_seconds: float = 0.0
    alerts_ingested: int = 0
    incidents: int = 0
    verdict: str = ""
    actions_proposed: list[str] = field(default_factory=list)
    actions_executed: list[str] = field(default_factory=list)
    actions_rolled_back: list[str] = field(default_factory=list)
    audit_records: int = 0
    #: None when no decisions were recorded, so there was no chain to check.
    #: False would read as a verification failure, which is a different claim.
    audit_chain_ok: Optional[bool] = None
    findings: list[str] = field(default_factory=list)
    degraded: list[str] = field(default_factory=list)
    failure: str = ""
    results_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "succeeded": self.succeeded,
            "provenance": self.provenance.value,
            "provenance_caution": self.provenance.caution,
            "started_at": self.started_at.isoformat(),
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "alerts_ingested": self.alerts_ingested,
            "incidents": self.incidents,
            "verdict": self.verdict,
            "actions_proposed": list(self.actions_proposed),
            "actions_executed": list(self.actions_executed),
            "actions_rolled_back": list(self.actions_rolled_back),
            "audit_records": self.audit_records,
            "audit_chain_ok": self.audit_chain_ok,
            "findings": list(self.findings),
            "degraded": list(self.degraded),
            "failure": self.failure,
            "results_file": self.results_file,
            "synthetic": self.provenance is not DataProvenance.CONTROLLED_LIVE,
        }


class DemoRunError(RuntimeError):
    """A demonstration could not be started."""


def run_demo(
    scenario: DemoScenario,
    *,
    operational_dsn: str,
    mode_state: ModeState,
    workdir: Optional[Path] = None,
    console: Any = None,
    seed: int = 7,
    allow_llm: bool = False,
    results_dir: Optional[Path] = None,
) -> DemoOutcome:
    """Run one scenario, in isolation, through the real pipeline.

    Raises :class:`DemoRunError` before anything happens when a required
    dependency is missing or isolation cannot be established. Once running,
    failures are returned as an outcome rather than raised: a demonstration
    that broke halfway should report what it managed, not vanish.
    """
    from src.demo.mode import enter_demo_mode, leave_demo_mode

    runnable, notes = scenario.check_dependencies()
    if not runnable:
        # Reported before execution begins, which is the only useful time.
        raise DemoRunError(
            f"{scenario.name} cannot run: " + "; ".join(notes)
        )

    isolated = demo_dsn(operational_dsn)
    assert_isolated(operational_dsn, isolated)

    workdir = workdir or Path(".demo")
    workdir.mkdir(parents=True, exist_ok=True)

    context = DemoContext(
        scenario=scenario, demo_dsn=isolated, operational_dsn=operational_dsn,
        workdir=workdir, console=console, seed=seed, allow_llm=allow_llm,
    )
    for note in notes:
        context.say(f"[yellow]{note}[/yellow]")

    transition = enter_demo_mode(mode_state, demo=scenario.name)
    if console is not None and transition.changed:
        console.print(f"  [yellow]{transition.detail}[/yellow]")

    started = datetime.now(timezone.utc)
    clock = time.perf_counter()
    outcome = DemoOutcome(
        scenario=scenario.name, succeeded=False,
        provenance=scenario.provenance, started_at=started,
    )
    outcome.degraded = [note for note in notes]

    try:
        produced = scenario.handler(context)
        if isinstance(produced, DemoOutcome):
            produced.started_at = started
            produced.degraded = [*outcome.degraded, *produced.degraded]
            outcome = produced
            outcome.succeeded = not outcome.failure
        else:
            outcome.succeeded = True
    except Exception as exc:  # noqa: BLE001
        logger.exception("demo %s failed", scenario.name)
        outcome.succeeded = False
        outcome.failure = f"{type(exc).__name__}: {exc}"
    finally:
        outcome.elapsed_seconds = time.perf_counter() - clock
        if scenario.cleanup is not None:
            try:
                scenario.cleanup(context)
            except Exception as exc:  # noqa: BLE001
                logger.warning("demo %s cleanup failed: %s", scenario.name, exc)
        # The mode is left as the caller found it. A demo that silently left
        # the session in demo mode would be the issue's rule 10 violated.
        back = leave_demo_mode(mode_state)
        if console is not None and back.changed:
            console.print(f"  [dim]{back.detail}[/dim]")

    if results_dir is not None and scenario.results_path:
        outcome.results_file = _write_results(outcome, results_dir, scenario.results_path)
    return outcome


def _write_results(outcome: DemoOutcome, results_dir: Path, filename: str) -> str:
    """Persist the outcome so a run is traceable and comparable."""
    import json

    results_dir.mkdir(parents=True, exist_ok=True)
    target = results_dir / filename
    payload = outcome.to_dict()
    payload["note"] = (
        "Demonstration output. Synthetic or replayed data unless provenance says "
        "controlled-live; not a measurement of production behaviour."
    )
    target.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return str(target)


# ── Shared pipeline helpers for the scenarios ───────────────────────────────


def build_demo_store(context: DemoContext):
    """An alert store pointed at the isolated demo database."""
    from src.wazuh.storage import AlertStore

    assert_isolated(context.operational_dsn, context.demo_dsn)
    return AlertStore(dsn=context.demo_dsn)


def build_demo_gate(context: DemoContext):
    """A real approval gate over simulated containment.

    The gate, the store and the audit log are production classes; only the
    backend is simulated, so nothing a demo approves can reach a real system.
    """
    from src.response.actions import ResponseExecutor
    from src.response.approval import ApprovalGate, ApprovalStore
    from src.response.audit import AuditLog
    from src.response.backend import SimulatedBackend

    tag = context.scenario.name
    return ApprovalGate(
        executor=ResponseExecutor(
            backend=SimulatedBackend(dsn=f"sqlite:///{context.workdir / f'{tag}-state.db'}")
        ),
        store=ApprovalStore(f"sqlite:///{context.workdir / f'{tag}-approvals.db'}"),
        audit=AuditLog(f"sqlite:///{context.workdir / f'{tag}-audit.db'}"),
    )


def label_demo_alerts(alerts: list[Any], source: str) -> list[Any]:
    """Stamp every alert with the demo source prefix.

    Storage isolation is the primary defence; this is the one that survives an
    alert being copied somewhere it should not be.
    """
    return [alert.model_copy(update={"source": source}) for alert in alerts]
