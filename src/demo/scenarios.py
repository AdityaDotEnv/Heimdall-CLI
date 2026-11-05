"""The registered demonstrations (issue #152, QoL#1).

Each covers one of the categories the issue asks for: benign activity,
suspicious activity, malicious activity, multiple related alerts forming an
incident, investigation and forensic findings, LLM explanation and mitigation,
and degraded-mode behaviour.

Every one drives the production pipeline -- the real alert store, the real
correlator, the real approval gate and audit log -- against the isolated demo
database. What differs between them is the input and which stages they exercise,
not the code they exercise it through.

Only scenarios that actually run are registered, which is why there is no
"controlled live telemetry" demo here: that needs the lab in #156, and listing
it before it exists would make the listing untrustworthy.
"""

from __future__ import annotations

import logging
from typing import Any

from src.demo.mode import DataProvenance
from src.demo.registry import (
    DemoCategory,
    DemoRegistry,
    DemoScenario,
    detector_dependency,
    ollama_dependency,
)
from src.demo.runner import (
    DemoContext,
    DemoOutcome,
    build_demo_gate,
    build_demo_store,
    label_demo_alerts,
)

logger = logging.getLogger(__name__)


def _stream(context: DemoContext, generator: str, *, noise: int = 20):
    """A labelled scenario stream from the production event generator."""
    from scripts.run_comparison import build_scenario_stream

    stream, _feed = build_scenario_stream(
        generator, context.seed, noise=noise, num_hosts=20
    )
    return stream


def _ingest(context: DemoContext, alerts: list[Any]) -> tuple[Any, int]:
    """Persist through the production store, into the isolated database."""
    store = build_demo_store(context)
    labelled = label_demo_alerts(alerts, context.alert_source())
    inserted = store.save_all(labelled)
    context.say(f"ingested {inserted} alerts into the isolated demo database")
    return store, inserted


def _correlate(context: DemoContext, alerts: list[Any]):
    """Group with the production correlator."""
    from src.evaluation.comparison import EntityCorrelator

    correlator = EntityCorrelator(window_seconds=3600)
    for alert in alerts:
        correlator.add(alert)
    incidents = sorted(correlator.incidents, key=lambda i: len(i.alert_ids), reverse=True)
    context.say(f"correlated into {len(incidents)} entity group(s)")
    return incidents


def _triage(context: DemoContext, alerts: list[Any]) -> tuple[str, list[str]]:
    """Verdict for the demo, with the source of it stated.

    Deterministic unless a live model was explicitly allowed, because a
    demonstration that changes its verdict between rehearsal and performance is
    not a demonstration.
    """
    degraded: list[str] = []
    if context.allow_llm:
        from scripts.run_attack_demo import build_triager, live_triage

        triager, model, reason = build_triager()
        if triager is not None:
            verdict = live_triage(triager, alerts[-1], model)
            context.say(f"triaged by {model}: {verdict.final_verdict.value}")
            return verdict.final_verdict.value, degraded
        degraded.append(f"live triage unavailable ({reason}); using the deterministic stand-in")

    from scripts.run_attack_demo import standin_triage

    verdict = standin_triage(alerts)
    context.say(
        f"triaged by the deterministic stand-in: {verdict.final_verdict.value} "
        f"[yellow](a severity-and-tactic rule, not the LLM reasoning path)[/yellow]"
    )
    return verdict.final_verdict.value, degraded


def _containable(alerts: list[Any], decision: Any) -> Any:
    """The most recent alert in the incident that containment can act on.

    Containment targets come from structured alert fields and the ATT&CK
    mapping, so the newest alert is often not the actionable one: a
    mass-file-modification event carries no source address, and an alert with
    no post-compromise tactic yields nothing to isolate. Asking the recommender
    which alerts produce proposals is more honest than guessing from field
    presence -- it is the same question the response layer asks.

    An analyst contains what the incident identified rather than whatever
    arrived last. Falls back to the newest alert so the caller always has one
    and the "nothing proposed" path is still exercised.
    """
    from src.evaluation.comparison import _as_recommender_alert
    from src.response.recommend import recommend_actions

    for alert in reversed(alerts):
        if recommend_actions(_as_recommender_alert(alert), decision):
            return alert
    return alerts[-1]


def _respond(context: DemoContext, alert: Any, verdict: str, outcome: DemoOutcome) -> None:
    """Propose, approve and roll back through the production gate."""
    from src.models.response_action import RecommendedAction
    from src.response.recommend import recommend_actions

    class Decision:
        final_verdict = verdict
        confidence = 0.85
        needs_review = False

    from src.evaluation.comparison import _as_recommender_alert

    proposals: list[RecommendedAction] = recommend_actions(
        _as_recommender_alert(alert), Decision()
    )
    seen: set[tuple[str, str]] = set()
    unique = []
    for proposal in proposals:
        key = (proposal.action.value, proposal.target)
        if key not in seen:
            seen.add(key)
            unique.append(proposal)

    outcome.actions_proposed = [f"{p.action.value} {p.target}" for p in unique]
    if not unique:
        context.say("no containment proposed for this alert")
        return

    gate = build_demo_gate(context)
    for proposal in unique:
        submitted = gate.submit(
            proposal, investigation_id=f"demo-{context.scenario.name}", alert_id=alert.id
        )
        if submitted.executed:
            outcome.actions_executed.append(f"{proposal.action.value} {proposal.target}")
            continue
        # The gate asked for a human, exactly as it would in production. The
        # demo answers explicitly rather than widening policy to avoid the
        # question.
        context.say(
            f"[yellow]{proposal.action.value} {proposal.target} requires approval[/yellow] "
            f"— answering yes on the operator's behalf for this demonstration"
        )
        decided = gate.approve(
            submitted.request.id, actor="demo-operator",
            reason="approved as part of a demonstration",
        )
        if decided.executed:
            outcome.actions_executed.append(f"{proposal.action.value} {proposal.target}")

    # Withdraw every containment the demo applied, so a rehearsal leaves
    # nothing in force and can be run again.
    for record in gate.store.all_requests():
        if gate.audit.has_approval(record.id):
            reverted = gate.rollback(record.id, actor="demo-operator")
            if reverted.status.value in ("succeeded", "noop"):
                outcome.actions_rolled_back.append(f"{record.action.value} {record.target}")

    verification = gate.audit.verify()
    outcome.audit_records = gate.audit.count()
    outcome.audit_chain_ok = verification.ok
    context.say(
        f"{outcome.audit_records} decisions recorded; {verification.summary()}"
    )


# ── Handlers ────────────────────────────────────────────────────────────────


def _attack_demo(generator: str, *, with_response: bool = True):
    """A handler for one attack scenario, ingest through rollback."""

    def handler(context: DemoContext) -> DemoOutcome:
        outcome = DemoOutcome(
            scenario=context.scenario.name, succeeded=True,
            provenance=context.scenario.provenance,
            started_at=__import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            ),
        )
        stream = _stream(context, generator)
        alerts = stream.alerts
        _store, inserted = _ingest(context, alerts)
        outcome.alerts_ingested = inserted

        incidents = _correlate(context, alerts)
        outcome.incidents = len(incidents)
        incident_alerts = (
            [a for a in alerts if a.id in set(incidents[0].alert_ids)] if incidents else alerts
        )

        verdict, degraded = _triage(context, incident_alerts)
        outcome.verdict = verdict
        outcome.degraded.extend(degraded)

        if with_response and verdict == "escalate":
            class _Decision:
                final_verdict = verdict
                confidence = 0.85
                needs_review = False

            _respond(
                context, _containable(incident_alerts, _Decision()), verdict, outcome
            )
        elif with_response:
            context.say(f"verdict is {verdict}; containment is only proposed for escalate")

        outcome.findings.append(
            f"{inserted} alerts, {len(incidents)} entity groups, verdict {verdict}"
        )
        return outcome

    return handler


def _benign_demo(context: DemoContext) -> DemoOutcome:
    """Activity built to look suspicious that must not be escalated."""
    import datetime as _dt

    outcome = DemoOutcome(
        scenario=context.scenario.name, succeeded=True,
        provenance=context.scenario.provenance,
        started_at=_dt.datetime.now(_dt.timezone.utc),
    )
    stream = _stream(context, "phishing-credential", noise=30)
    alerts = [event.alert for event in stream.events if not event.malicious]
    context.say(
        f"{len(alerts)} benign events, including the scenario's own lookalikes "
        f"(out-of-hours access, bulk reads)"
    )

    _store, inserted = _ingest(context, alerts)
    outcome.alerts_ingested = inserted
    incidents = _correlate(context, alerts)
    outcome.incidents = len(incidents)

    verdict, degraded = _triage(context, alerts)
    outcome.verdict = verdict
    outcome.degraded.extend(degraded)

    if verdict == "escalate":
        # The control failing is a real result, and the demo says so rather
        # than presenting it as a success.
        outcome.failure = (
            "the benign control was escalated; that is a false positive, not a "
            "successful demonstration"
        )
        outcome.succeeded = False
    else:
        context.say("[green]nothing contained — the control behaved correctly[/green]")
        outcome.findings.append("benign activity was not escalated and nothing was contained")
    return outcome


def _degraded_demo(context: DemoContext) -> DemoOutcome:
    """What happens when the evidence is not there.

    The most useful demonstration in the set for an operator deciding whether
    to trust the system: it shows the schema gate declining, the verdict coming
    out as insufficient evidence, and containment not being proposed.
    """
    import datetime as _dt

    from src.reasoning.verdict import Verdict, assess_verdict, collect_signals, profile_evidence

    outcome = DemoOutcome(
        scenario=context.scenario.name, succeeded=True,
        provenance=context.scenario.provenance,
        started_at=_dt.datetime.now(_dt.timezone.utc),
    )

    from src.models.alert import Alert, Severity

    sparse = Alert(
        id="demo-degraded-0001",
        ts=_dt.datetime.now(_dt.timezone.utc),
        severity=Severity.HIGH,
        source=context.alert_source(),
    )
    context.say("an alert arrives with no rule, no host, no address and no raw log")

    _store, inserted = _ingest(context, [sparse])
    outcome.alerts_ingested = inserted

    profile = profile_evidence(sparse)
    context.say(
        f"evidence completeness {profile.completeness:.0%}; missing "
        f"{', '.join(item.name for item in profile.missing)}"
    )

    assessment = assess_verdict(
        evidence=profile,
        signals=collect_signals(triage=type("T", (), {"verdict": "escalate", "confidence": 0.99})()),
        detection_confidence=0.99,
    )
    outcome.verdict = assessment.verdict.value
    context.say(
        f"a model claimed 99% confidence, and the verdict is "
        f"[bold]{assessment.verdict.value}[/bold] — confidence alone does not carry a verdict"
    )
    for reason in assessment.rationale:
        context.say(f"[dim]{reason}[/dim]")

    if assessment.verdict is not Verdict.INSUFFICIENT_EVIDENCE:
        outcome.failure = (
            f"expected insufficient_evidence with no supporting evidence, got "
            f"{assessment.verdict.value}"
        )
        outcome.succeeded = False
    else:
        outcome.findings.append(
            "a high-confidence claim with no evidence resolved to insufficient_evidence, "
            "and no containment was proposed"
        )
    return outcome


def _forensic_demo(context: DemoContext) -> DemoOutcome:
    """Evidence-grounded explanation and framework-guided mitigation."""
    import datetime as _dt

    from src.cli.explain import build_explanation
    from src.mitigation import next_steps
    from src.reasoning.verdict import profile_evidence

    outcome = DemoOutcome(
        scenario=context.scenario.name, succeeded=True,
        provenance=context.scenario.provenance,
        started_at=_dt.datetime.now(_dt.timezone.utc),
    )

    stream = _stream(context, "apt-intrusion", noise=10)
    alerts = stream.alerts
    _store, inserted = _ingest(context, alerts)
    outcome.alerts_ingested = inserted

    incidents = _correlate(context, alerts)
    outcome.incidents = len(incidents)
    subject = [a for a in alerts if a.id in set(incidents[0].alert_ids)][-1] if incidents else alerts[-1]

    verdict, degraded = _triage(context, alerts)
    outcome.verdict = verdict
    outcome.degraded.extend(degraded)

    explanation = build_explanation(subject, provenance="demonstration")
    observed = len([s for s in explanation.statements() if s.origin.value == "observed"])
    context.say(
        f"explanation built: {observed} observed statements, each labelled with its origin"
    )

    profile = profile_evidence(subject)
    steps = next_steps(
        techniques=list(subject.mitre_techniques or []),
        available_evidence=[item.name for item in profile.present],
    )
    context.say(
        f"{len(steps.recommended)} framework-guided recommendation(s), "
        f"{len(steps.investigative)} investigative step(s)"
    )
    for recommendation in steps.recommended[:3]:
        context.say(f"[dim]- {recommendation.mitigation.action[:90]}[/dim]")

    outcome.findings.append(
        f"explanation with {observed} observed statements and "
        f"{len(steps.recommended)} framework-guided recommendations"
    )
    if not steps.investigative:
        outcome.failure = "next steps were empty, which should be impossible"
        outcome.succeeded = False
    return outcome


# ── Registration ────────────────────────────────────────────────────────────


def build_demo_registry() -> DemoRegistry:
    """Every demonstration that actually runs."""
    registry = DemoRegistry()
    registry.extend([
        DemoScenario(
            name="benign-activity",
            description="Normal activity that resembles an attack, and must not be escalated",
            category=DemoCategory.BENIGN,
            expected_severity="low to medium",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=5,
            demonstrates=(
                "false-alarm handling: out-of-hours access and bulk file reads are not "
                "treated as an incident"
            ),
            handler=_benign_demo,
            results_path="demo-benign-activity.json",
        ),
        DemoScenario(
            name="brute-force",
            description="Credential brute force escalating to a successful login",
            category=DemoCategory.SUSPICIOUS,
            expected_severity="high",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=10,
            demonstrates="detection and correlation of a repeated-failure burst",
            dependencies=(detector_dependency(),),
            handler=_attack_demo("apt-intrusion", with_response=False),
            results_path="demo-brute-force.json",
        ),
        DemoScenario(
            name="phishing-credential",
            description="Phishing-led credential compromise, alert through containment",
            category=DemoCategory.MALICIOUS,
            expected_severity="critical",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=15,
            demonstrates=(
                "the full response path: correlate, triage, propose, approve, execute, "
                "audit and roll back"
            ),
            dependencies=(detector_dependency(), ollama_dependency()),
            handler=_attack_demo("phishing-credential"),
            results_path="demo-phishing-credential.json",
        ),
        DemoScenario(
            name="multi-stage-attack",
            description="APT intrusion whose many alerts form one incident",
            category=DemoCategory.INCIDENT,
            expected_severity="critical",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=15,
            demonstrates="alert reduction: many related alerts presented as a single case",
            dependencies=(detector_dependency(),),
            handler=_attack_demo("apt-intrusion"),
            results_path="demo-multi-stage-attack.json",
        ),
        DemoScenario(
            name="ransomware",
            description="Ransomware delivery, spread and encryption indicators",
            category=DemoCategory.MALICIOUS,
            expected_severity="critical",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=12,
            demonstrates=(
                "a different attack producing a different containment decision, and that "
                "targets come from alert fields rather than from the newest event"
            ),
            dependencies=(detector_dependency(),),
            handler=_attack_demo("ransomware"),
            results_path="demo-ransomware.json",
        ),
        DemoScenario(
            name="forensic-investigation",
            description="Evidence-grounded explanation and framework-guided mitigation",
            category=DemoCategory.FORENSIC,
            expected_severity="critical",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=12,
            demonstrates=(
                "provenance-labelled explanation and ATT&CK-referenced recommendations with "
                "their operational cost"
            ),
            handler=_forensic_demo,
            results_path="demo-forensic-investigation.json",
        ),
        DemoScenario(
            name="degraded-evidence",
            description="An alert with almost no evidence, and a model claiming 99% confidence",
            category=DemoCategory.DEGRADED,
            expected_severity="high, but unassessable",
            provenance=DataProvenance.SYNTHETIC,
            duration_seconds=5,
            demonstrates=(
                "the fail-safe path: confidence alone does not carry a verdict, and nothing "
                "is contained on evidence that is not there"
            ),
            handler=_degraded_demo,
            results_path="demo-degraded-evidence.json",
        ),
    ])
    return registry
