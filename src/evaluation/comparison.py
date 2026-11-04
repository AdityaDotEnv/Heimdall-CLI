"""Baseline-vs-Heimdall comparison harness (issue #119, TG#4).

The challenge asks for quantified results against a rule-based baseline,
covering detection quality, false alarms, investigation time, response time and
analyst effort. This module replays the *same* labelled event stream through two
arms and measures both the same way:

* **baseline** -- :class:`src.baseline.rules.RuleBaseline`: severity thresholds,
  static rules, no correlation, a human approving every action.
* **heimdall** -- automated triage, entity correlation into incidents, and a
  risk-tiered approval policy that acts alone on LOW-tier containment.

Two design rules keep the numbers meaningful.

**Timestamps are written, then read back.** Each arm plays out its workflow
against a simulated clock and records what happened to the real hash-chained
:class:`~src.response.audit.AuditLog`. Every latency metric is then recomputed
by reading that log. Nothing is hand-entered, and a metric that disagrees with
the log is a bug rather than a reporting choice.

**Neither arm sees the labels.** Ground truth lives under a separate key on the
generated events (``GROUND_TRUTH_KEY``) and is split off before either arm runs.
Scoring happens afterwards, against the detections each arm produced.

What this measures, and what it does not: the timing, correlation and effort
model is genuinely exercised here. Detection *quality* for the Heimdall arm is
only a real measurement when a live or recorded triage oracle is supplied -- the
CI-safe default is a documented stand-in, and metrics derived from it are
labelled ``provisional`` all the way into the report.
"""

from __future__ import annotations

import hashlib
import logging
import statistics
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional, Protocol, Sequence

from src.baseline.rules import BaselineConfig, RuleBaseline
from src.evaluation.metrics import compute_binary_metrics
from src.models.alert import Alert
from src.models.approval import AuditEvent, AuditRecord
from src.models.response_action import ActionType, RecommendedAction, RiskTier
from src.response.actions import risk_tier_for
from src.response.audit import AuditLog

logger = logging.getLogger(__name__)


# ── Assumptions, stated once and carried into the report ────────────────────


@dataclass
class AnalystModel:
    """Human-in-the-loop timing assumptions.

    These are assumptions, not measurements, and the report prints them beside
    every result that depends on them. The defaults are deliberately
    conservative towards the baseline: a four-minute manual triage and a
    five-minute approval turnaround are brisk for a real SOC.
    """

    #: How long an analyst takes to answer an approval request, either arm.
    analyst_response_seconds: float = 300.0
    #: Manual triage of one ticket in the baseline arm. The baseline has no
    #: correlation, so this is paid per alert, and tickets queue behind it.
    baseline_triage_seconds_per_alert: float = 240.0
    #: Automated triage latency per alert in the Heimdall arm. Alerts are
    #: triaged concurrently with the stream rather than queued behind a human.
    heimdall_triage_seconds: float = 20.0
    #: How long a containment action takes to take effect once approved.
    execution_seconds: float = 5.0
    #: How long a rollback takes, for time-to-recovery.
    rollback_seconds: float = 30.0
    #: Number of analysts working the baseline queue.
    baseline_analysts: int = 1

    def assumptions(self) -> dict[str, Any]:
        """The assumption block the report reproduces verbatim."""
        return {
            "analyst_response_seconds": self.analyst_response_seconds,
            "baseline_triage_seconds_per_alert": self.baseline_triage_seconds_per_alert,
            "heimdall_triage_seconds": self.heimdall_triage_seconds,
            "execution_seconds": self.execution_seconds,
            "rollback_seconds": self.rollback_seconds,
            "baseline_analysts": self.baseline_analysts,
            "notes": [
                "All values are modelled, not observed. No human was timed.",
                "The baseline pays manual triage per alert because it does not correlate; "
                "tickets are worked first-in-first-out by the configured number of analysts.",
                "Both arms pay the same analyst_response_seconds for an approval, so any MTTR "
                "difference comes from how many approvals each arm needs, not from a cheaper human.",
                "Heimdall auto-approves LOW risk-tier containment only; HIGH tier waits for a human "
                "in both arms.",
            ],
        }


# ── Triage oracles ──────────────────────────────────────────────────────────


@dataclass
class TriageOpinion:
    """What a triage oracle concluded about one alert."""

    escalate: bool
    confidence: float
    needs_review: bool = False
    verdict: str = ""

    def __post_init__(self) -> None:
        if not self.verdict:
            self.verdict = "escalate" if self.escalate else "monitor"


class TriageOracle(Protocol):
    """Anything that can give Heimdall's verdict on an alert.

    The protocol exists so the harness does not care whether the verdict came
    from a live LangGraph run, a recording of one, or the CI stand-in.
    """

    #: Whether detection-quality metrics derived from this oracle are a real
    #: measurement. False means the report labels them ``provisional``.
    measures_detection_quality: bool

    name: str

    def triage(self, alert: Alert) -> TriageOpinion: ...


#: Tactics (by ATT&CK name or ID) that the stub treats as post-compromise.
_SERIOUS_TACTICS: frozenset[str] = frozenset({
    "credential access", "privilege escalation", "lateral movement",
    "collection", "exfiltration", "command and control", "impact",
    "ta0006", "ta0004", "ta0008", "ta0009", "ta0010", "ta0011", "ta0040",
})


@dataclass
class StubTriageOracle:
    """Deterministic stand-in for the LLM triage path, for CI-safe runs.

    **This does not measure Heimdall's detection quality.** It applies a plain
    feature rule -- a meaningful rule level together with a post-compromise
    ATT&CK tactic -- and then overlays configured miss and false-alarm rates so
    the harness's timing, correlation and effort model can be exercised
    end to end without an Ollama instance.

    The error overlay is keyed on a hash of the alert id, so a given alert gets
    the same treatment on every run and across both arms: reruns are
    reproducible, and no per-run luck leaks into the comparison.

    ``miss_rate`` and ``false_alarm_rate`` are *inputs*, not findings. Any
    precision or recall computed from this oracle is a restatement of them and
    is reported as ``provisional`` for exactly that reason.
    """

    miss_rate: float = 0.05
    false_alarm_rate: float = 0.02
    level_floor: int = 8
    name: str = "stub"
    measures_detection_quality: bool = False

    def triage(self, alert: Alert) -> TriageOpinion:
        level = alert.severity_raw or 0
        tactics = {str(t).strip().lower() for t in (alert.mitre_tactics or [])}
        tactics |= {str(t).strip().lower() for t in (alert.mitre_techniques or [])}
        serious = bool(tactics & _SERIOUS_TACTICS)

        escalate = level >= self.level_floor and serious
        roll = _stable_unit_interval(alert.id)

        if escalate and roll < self.miss_rate:
            escalate = False  # modelled miss
        elif not escalate and roll > (1.0 - self.false_alarm_rate):
            escalate = True  # modelled false alarm

        confidence = 0.85 if serious and level >= 10 else 0.55
        return TriageOpinion(
            escalate=escalate,
            confidence=confidence,
            needs_review=confidence < 0.6,
        )


@dataclass
class ReplayTriageOracle:
    """Replays recorded triage verdicts, so a live run can be scored offline.

    Records are ``{"alert_id", "verdict", "confidence", "needs_review"}``. An
    alert with no recording raises rather than silently defaulting: a gap in a
    recording is a gap in the result, and quietly treating it as ``monitor``
    would understate Heimdall's alert volume.
    """

    opinions: dict[str, TriageOpinion]
    name: str = "replay"
    measures_detection_quality: bool = True

    @classmethod
    def from_records(cls, records: Iterable[dict[str, Any]]) -> "ReplayTriageOracle":
        opinions: dict[str, TriageOpinion] = {}
        for record in records:
            alert_id = str(record["alert_id"])
            verdict = str(record.get("verdict", "monitor")).lower()
            opinions[alert_id] = TriageOpinion(
                escalate=verdict == "escalate",
                confidence=float(record.get("confidence", 0.0) or 0.0),
                needs_review=bool(record.get("needs_review", False)),
                verdict=verdict,
            )
        return cls(opinions=opinions)

    def triage(self, alert: Alert) -> TriageOpinion:
        try:
            return self.opinions[alert.id]
        except KeyError:
            raise KeyError(
                f"no recorded triage verdict for alert {alert.id}; "
                "the recording does not cover this stream"
            ) from None


def _stable_unit_interval(key: str) -> float:
    """A deterministic value in [0, 1) derived from `key`.

    Used instead of a seeded RNG so the value depends only on the alert, not on
    how many alerts happened to be drawn before it.
    """
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") / float(1 << 64)


# ── Incident correlation (the Heimdall arm only) ─────────────────────────────


@dataclass
class Incident:
    """A group of escalated alerts believed to be one event."""

    id: str
    alert_ids: list[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    entities: set[str] = field(default_factory=set)


class EntityCorrelator:
    """Groups escalated alerts that share an entity inside a time window.

    This is ordinary SIEM correlation, not the LLM campaign correlator: alerts
    are joined when they mention the same host, account or address and fall
    within ``window_seconds`` of an alert already in the group. Deliberately
    mechanical -- the alert-reduction number should come from a rule a reviewer
    can check by hand, and it must never consult the labels.
    """

    def __init__(self, window_seconds: float = 1800.0) -> None:
        self.window_seconds = window_seconds
        self._incidents: list[Incident] = []

    def add(self, alert: Alert) -> Incident:
        entities = _entities_of(alert)
        for incident in reversed(self._incidents):
            if not (incident.entities & entities):
                continue
            assert incident.last_seen is not None
            if (alert.ts - incident.last_seen).total_seconds() > self.window_seconds:
                continue
            incident.alert_ids.append(alert.id)
            incident.entities |= entities
            incident.last_seen = max(incident.last_seen, alert.ts)
            return incident

        incident = Incident(
            id=f"INC-{len(self._incidents) + 1:04d}",
            alert_ids=[alert.id],
            first_seen=alert.ts,
            last_seen=alert.ts,
            entities=set(entities),
        )
        self._incidents.append(incident)
        return incident

    @property
    def incidents(self) -> list[Incident]:
        return list(self._incidents)


def _entities_of(alert: Alert) -> set[str]:
    """Join keys for correlation, namespaced so a host cannot match an IP."""
    keys: set[str] = set()
    if alert.agent_name:
        keys.add(f"host:{alert.agent_name}")
    elif alert.agent_id:
        keys.add(f"host:{alert.agent_id}")
    if alert.source_ip:
        keys.add(f"ip:{alert.source_ip}")
    if alert.dest_ip:
        keys.add(f"ip:{alert.dest_ip}")
    if alert.user:
        keys.add(f"user:{alert.user}")
    return keys


# ── The stream under test ───────────────────────────────────────────────────


@dataclass
class StreamEvent:
    """One normalised alert plus the label used to score it afterwards."""

    alert: Alert
    malicious: bool
    scenario: str
    stage: str = ""


@dataclass
class Stream:
    """A labelled, time-ordered run for both arms to replay.

    Construction lives in the harness script, which may import the event
    generator; this package stays free of that dependency so the arms can be
    tested against hand-built streams.
    """

    name: str
    seed: int
    events: list[StreamEvent]

    def __post_init__(self) -> None:
        self.events.sort(key=lambda event: event.alert.ts)

    @property
    def alerts(self) -> list[Alert]:
        return [event.alert for event in self.events]

    @property
    def labels(self) -> dict[str, bool]:
        return {event.alert.id: event.malicious for event in self.events}

    @property
    def malicious_events(self) -> list[StreamEvent]:
        return [event for event in self.events if event.malicious]

    def ground_truth_incidents(self) -> dict[str, dict[str, Any]]:
        """Scenario instances present in the stream, with their first event.

        One entry per scenario that contributed malicious events. A benign-only
        stream returns nothing, which is the point of running one: there is no
        incident to detect, so every detection is a false alarm.
        """
        incidents: dict[str, dict[str, Any]] = {}
        for event in self.malicious_events:
            entry = incidents.setdefault(
                event.scenario,
                {"scenario": event.scenario, "alert_ids": set(), "first_event": event.alert.ts},
            )
            entry["alert_ids"].add(event.alert.id)
            entry["first_event"] = min(entry["first_event"], event.alert.ts)
        return incidents


# ── Arm results ─────────────────────────────────────────────────────────────


@dataclass
class ArmRun:
    """What one arm did with one stream.

    Holds the *structure* of the run -- which alerts were escalated and how
    they were grouped. Every latency in the report is read back out of
    ``audit`` rather than stored here, so the log stays the single source of
    truth for timing.
    """

    arm: str
    audit: AuditLog
    escalated: dict[str, bool]
    incidents: list[Incident]
    #: Tickets or incidents, keyed by the id used as ``investigation_id`` in
    #: the audit log, mapped to the alert ids they cover.
    case_alerts: dict[str, list[str]]
    triage_oracle: str = ""
    measures_detection_quality: bool = True


#: Actor recorded for a human decision. The audit log distinguishes this from
#: ``"auto"``, which is how analyst effort is counted back out of it.
ANALYST_ACTOR = "analyst"
AUTO_ACTOR = "auto"


# ── Baseline arm ────────────────────────────────────────────────────────────


def run_baseline_arm(
    stream: Stream,
    *,
    analyst: AnalystModel,
    audit: AuditLog,
    config: Optional[BaselineConfig] = None,
) -> ArmRun:
    """Replay `stream` through the rule baseline and record what happened.

    The queue is the whole point. Rules fire the instant an alert arrives, but
    nothing is *detected* until an analyst works the ticket, and tickets are
    worked first-in-first-out. So the baseline's detection latency is dominated
    by how many tickets are ahead of the one that matters -- which is the cost
    of not correlating, expressed in minutes.

    Approval turnaround is modelled as a fixed delay rather than a second
    queue. That is generous to the baseline, which needs far more approvals
    than Heimdall; modelling it as a queue would widen the gap.
    """
    baseline = RuleBaseline(config)
    escalated: dict[str, bool] = {}
    case_alerts: dict[str, list[str]] = {}
    incidents: list[Incident] = []

    # Free times for each analyst working the triage queue.
    servers = [_epoch()] * max(1, analyst.baseline_analysts)
    executed: set[tuple[str, str]] = set()

    for index, event in enumerate(stream.events):
        alert = event.alert
        verdict = baseline.evaluate(alert)
        escalated[alert.id] = verdict.escalate
        if not verdict.escalate:
            continue

        # The ticket waits for the first free analyst, then costs a full manual
        # triage. No correlation means no way to triage two tickets as one.
        server = min(range(len(servers)), key=lambda i: servers[i])
        start = max(alert.ts, servers[server])
        detected_at = start + timedelta(seconds=analyst.baseline_triage_seconds_per_alert)
        servers[server] = detected_at

        case_id = f"TKT-{index + 1:05d}"
        case_alerts[case_id] = [alert.id]
        incidents.append(
            Incident(
                id=case_id,
                alert_ids=[alert.id],
                first_seen=alert.ts,
                last_seen=alert.ts,
                entities=_entities_of(alert),
            )
        )

        audit.append(
            AuditRecord(
                sequence=0,
                event=AuditEvent.DETECTED,
                timestamp=detected_at,
                investigation_id=case_id,
                alert_id=alert.id,
                actor=ANALYST_ACTOR,
                reason=f"manual triage of ticket matching {', '.join(verdict.matched_rules)}",
                verdict="escalate",
            )
        )

        for action in baseline.playbook(alert, verdict):
            _play_action(
                action,
                audit=audit,
                case_id=case_id,
                alert_id=alert.id,
                detected_at=detected_at,
                analyst=analyst,
                auto_approve=False,  # the baseline never acts alone
                executed=executed,
            )

    return ArmRun(
        arm="baseline",
        audit=audit,
        escalated=escalated,
        incidents=incidents,
        case_alerts=case_alerts,
        triage_oracle="rules",
        measures_detection_quality=True,
    )


# ── Heimdall arm ────────────────────────────────────────────────────────────


def run_heimdall_arm(
    stream: Stream,
    *,
    analyst: AnalystModel,
    audit: AuditLog,
    oracle: Optional[TriageOracle] = None,
    correlation_window_seconds: float = 1800.0,
) -> ArmRun:
    """Replay `stream` through automated triage, correlation and tiered approval.

    Two things differ from the baseline, and both are visible in the log:
    triage does not queue behind a human, and LOW risk-tier containment is
    auto-approved, so the analyst's five minutes only lands on actions that
    actually warrant a person.
    """
    oracle = oracle or StubTriageOracle()
    correlator = EntityCorrelator(correlation_window_seconds)
    escalated: dict[str, bool] = {}
    case_alerts: dict[str, list[str]] = {}
    detected_cases: set[str] = set()
    executed: set[tuple[str, str]] = set()

    for event in stream.events:
        alert = event.alert
        opinion = oracle.triage(alert)
        escalated[alert.id] = opinion.escalate
        if not opinion.escalate:
            continue

        triaged_at = alert.ts + timedelta(seconds=analyst.heimdall_triage_seconds)
        incident = correlator.add(alert)
        case_alerts.setdefault(incident.id, []).append(alert.id)

        # One detection record per incident: later alerts enrich a case that is
        # already open rather than opening another one.
        if incident.id not in detected_cases:
            detected_cases.add(incident.id)
            audit.append(
                AuditRecord(
                    sequence=0,
                    event=AuditEvent.DETECTED,
                    timestamp=triaged_at,
                    investigation_id=incident.id,
                    alert_id=alert.id,
                    actor=AUTO_ACTOR,
                    reason="automated triage escalated the alert and opened an incident",
                    verdict=opinion.verdict,
                    confidence=opinion.confidence,
                )
            )

        for action in _heimdall_actions(alert, opinion):
            _play_action(
                action,
                audit=audit,
                case_id=incident.id,
                alert_id=alert.id,
                detected_at=triaged_at,
                analyst=analyst,
                auto_approve=not action.requires_approval and action.risk_tier is RiskTier.LOW,
                executed=executed,
            )

    return ArmRun(
        arm="heimdall",
        audit=audit,
        escalated=escalated,
        incidents=correlator.incidents,
        case_alerts=case_alerts,
        triage_oracle=oracle.name,
        measures_detection_quality=bool(oracle.measures_detection_quality),
    )


def _heimdall_actions(alert: Alert, opinion: TriageOpinion) -> list[RecommendedAction]:
    """Containment proposed for one escalated alert.

    Delegates to the shipped :func:`~src.response.recommend.recommend_actions`
    so the harness scores the policy the product actually has, not a copy of it
    that could drift.
    """
    from src.response.recommend import recommend_actions

    return recommend_actions(
        _as_recommender_alert(alert),
        opinion,
        guard_flagged=opinion.needs_review,
    )


def _as_recommender_alert(alert: Alert) -> dict[str, Any]:
    """The flat alert view ``recommend_actions`` expects."""
    return {
        "id": alert.id,
        "source_ip": alert.source_ip,
        "dest_ip": alert.dest_ip,
        "agent_name": alert.agent_name,
        "agent_id": alert.agent_id,
        "user": alert.user,
        "severity": alert.severity.value if alert.severity else None,
        "rule_description": alert.rule_description,
        "mitre_tactics": _tactic_ids(alert.mitre_tactics),
        "mitre_techniques": list(alert.mitre_techniques or []),
    }


#: ATT&CK tactic names to IDs. The event generator emits names, while the
#: response policy matches on IDs, so the harness normalises rather than
#: letting every tactic check quietly miss.
_TACTIC_IDS: dict[str, str] = {
    "reconnaissance": "TA0043",
    "resource development": "TA0042",
    "initial access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege escalation": "TA0004",
    "defense evasion": "TA0005",
    "credential access": "TA0006",
    "discovery": "TA0007",
    "lateral movement": "TA0008",
    "collection": "TA0009",
    "command and control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}


def _tactic_ids(tactics: Optional[Sequence[str]]) -> list[str]:
    out: list[str] = []
    for tactic in tactics or []:
        text = str(tactic).strip()
        out.append(_TACTIC_IDS.get(text.lower(), text).upper())
    return out


# ── Shared action playout ───────────────────────────────────────────────────


def _play_action(
    action: RecommendedAction,
    *,
    audit: AuditLog,
    case_id: str,
    alert_id: str,
    detected_at: datetime,
    analyst: AnalystModel,
    auto_approve: bool,
    executed: set[tuple[str, str]],
) -> None:
    """Record one action's life: proposed, approved, run, and rolled back.

    Idempotency is enforced here the way :class:`ResponseExecutor` enforces it
    in production -- blocking an address twice in one run is one containment,
    not two, and counting it twice would inflate both arms' action totals.
    """
    key = (action.action.value, action.target)
    request_id = f"{case_id}-{action.action.value}-{action.target}"

    audit.append(
        AuditRecord(
            sequence=0,
            event=AuditEvent.RECOMMENDED,
            timestamp=detected_at,
            investigation_id=case_id,
            alert_id=alert_id,
            request_id=request_id,
            action=action.action,
            target=action.target,
            risk_tier=action.risk_tier,
            actor=AUTO_ACTOR,
            reason=action.rationale,
        )
    )

    if key in executed:
        audit.append(
            AuditRecord(
                sequence=0,
                event=AuditEvent.EXECUTED,
                timestamp=detected_at,
                investigation_id=case_id,
                alert_id=alert_id,
                request_id=request_id,
                action=action.action,
                target=action.target,
                risk_tier=action.risk_tier,
                actor=AUTO_ACTOR,
                reason="target is already in the requested state",
                execution_status="noop",
            )
        )
        return

    if auto_approve:
        approved_at = detected_at
        audit.append(
            AuditRecord(
                sequence=0,
                event=AuditEvent.AUTO_APPROVED,
                timestamp=approved_at,
                investigation_id=case_id,
                alert_id=alert_id,
                request_id=request_id,
                action=action.action,
                target=action.target,
                risk_tier=action.risk_tier,
                actor=AUTO_ACTOR,
                reason=f"{action.risk_tier.value} risk tier is within auto-approval policy",
            )
        )
    else:
        audit.append(
            AuditRecord(
                sequence=0,
                event=AuditEvent.APPROVAL_REQUESTED,
                timestamp=detected_at,
                investigation_id=case_id,
                alert_id=alert_id,
                request_id=request_id,
                action=action.action,
                target=action.target,
                risk_tier=action.risk_tier,
                actor=AUTO_ACTOR,
                reason="; ".join(action.approval_reasons) or "policy requires human approval",
            )
        )
        approved_at = detected_at + timedelta(seconds=analyst.analyst_response_seconds)
        audit.append(
            AuditRecord(
                sequence=0,
                event=AuditEvent.APPROVED,
                timestamp=approved_at,
                investigation_id=case_id,
                alert_id=alert_id,
                request_id=request_id,
                action=action.action,
                target=action.target,
                risk_tier=action.risk_tier,
                actor=ANALYST_ACTOR,
                reason="analyst approved the proposed containment",
            )
        )

    executed_at = approved_at + timedelta(seconds=analyst.execution_seconds)
    executed.add(key)
    audit.append(
        AuditRecord(
            sequence=0,
            event=AuditEvent.EXECUTED,
            timestamp=executed_at,
            investigation_id=case_id,
            alert_id=alert_id,
            request_id=request_id,
            action=action.action,
            target=action.target,
            risk_tier=action.risk_tier,
            actor=AUTO_ACTOR,
            reason="containment applied by the simulated backend",
            execution_status="succeeded",
        )
    )

    audit.append(
        AuditRecord(
            sequence=0,
            event=AuditEvent.ROLLED_BACK,
            timestamp=executed_at + timedelta(seconds=analyst.rollback_seconds),
            investigation_id=case_id,
            alert_id=alert_id,
            request_id=request_id,
            action=_reverse_of(action.action),
            target=action.target,
            risk_tier=RiskTier.LOW,
            actor=ANALYST_ACTOR,
            reason="containment withdrawn once the incident was closed",
            execution_status="succeeded",
        )
    )


_REVERSALS: dict[ActionType, ActionType] = {
    ActionType.BLOCK_IP: ActionType.UNBLOCK_IP,
    ActionType.ISOLATE_HOST: ActionType.RESTORE_HOST,
    ActionType.DISABLE_ACCOUNT: ActionType.ENABLE_ACCOUNT,
}


def _reverse_of(action: ActionType) -> ActionType:
    return _REVERSALS.get(action, action)


def _epoch() -> datetime:
    """A time before any stream, for seeding queue free-times."""
    return datetime.min.replace(tzinfo=timezone.utc)


# ── Scoring: everything below is read back out of the audit log ─────────────


@dataclass
class ArmMetrics:
    """Scored result for one arm on one stream."""

    arm: str
    triage_oracle: str
    measures_detection_quality: bool
    alert_level: dict[str, Any]
    incident_level: dict[str, Any]
    workload: dict[str, Any]
    latency: dict[str, Any]
    effort: dict[str, Any]
    actions: dict[str, Any]
    audit: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def score_arm(run: ArmRun, stream: Stream) -> ArmMetrics:
    """Turn one arm's audit log and detections into metrics.

    The only inputs are the log, the stream's labels, and which alerts the arm
    grouped into which case. Latencies are differences between timestamps that
    were written to the chained log during the run, so a number here can always
    be traced back to the two records that produced it.
    """
    records = run.audit.all_records()
    labels = stream.labels

    # -- per-alert quality ----------------------------------------------
    y_true = [1 if labels[event.alert.id] else 0 for event in stream.events]
    y_pred = [1 if run.escalated.get(event.alert.id, False) else 0 for event in stream.events]
    alert_level = compute_binary_metrics(y_true, None, y_pred)

    # -- per-incident quality -------------------------------------------
    gt_incidents = stream.ground_truth_incidents()
    malicious_ids = {event.alert.id for event in stream.malicious_events}

    true_cases: set[str] = set()
    false_cases: set[str] = set()
    for case_id, alert_ids in run.case_alerts.items():
        if malicious_ids & set(alert_ids):
            true_cases.add(case_id)
        else:
            false_cases.add(case_id)

    matched_gt: dict[str, set[str]] = {}
    for scenario, entry in gt_incidents.items():
        matches = {
            case_id
            for case_id, alert_ids in run.case_alerts.items()
            if entry["alert_ids"] & set(alert_ids)
        }
        if matches:
            matched_gt[scenario] = matches

    total_cases = len(run.case_alerts)
    incident_precision = (len(true_cases) / total_cases) if total_cases else 0.0
    incident_recall = (len(matched_gt) / len(gt_incidents)) if gt_incidents else None
    incident_f1 = (
        2 * incident_precision * incident_recall / (incident_precision + incident_recall)
        if incident_recall not in (None, 0.0) and incident_precision > 0
        else (0.0 if incident_recall is not None else None)
    )

    incident_level = {
        "ground_truth_incidents": len(gt_incidents),
        "cases_opened": total_cases,
        "true_positive_cases": len(true_cases),
        "false_positive_cases": len(false_cases),
        "missed_incidents": len(gt_incidents) - len(matched_gt),
        "precision": incident_precision,
        "recall": incident_recall,
        "f1": incident_f1,
        # Share of opened cases that turned out to be noise. This is the number
        # an analyst feels, as distinct from the per-alert false-positive rate.
        "false_case_rate": (len(false_cases) / total_cases) if total_cases else 0.0,
    }

    # -- workload and alert reduction ------------------------------------
    escalated_count = sum(1 for flag in run.escalated.values() if flag)
    workload = {
        "alerts_in_stream": len(stream.events),
        "alerts_escalated": escalated_count,
        "cases_presented": total_cases,
        "alerts_per_case": (escalated_count / total_cases) if total_cases else 0.0,
    }

    # -- latency, from the log -------------------------------------------
    detected_at = _first_timestamp(records, AuditEvent.DETECTED)
    executed_at = _first_timestamp(
        records, AuditEvent.EXECUTED, predicate=lambda r: r.execution_status == "succeeded"
    )
    recovered_at = _last_timestamp(records, AuditEvent.ROLLED_BACK)

    mttd: list[float] = []
    mttr: list[float] = []
    recovery: list[float] = []
    for scenario, entry in gt_incidents.items():
        cases = matched_gt.get(scenario)
        if not cases:
            continue  # never detected; counted as a miss in incident_level
        detection = min((detected_at[c] for c in cases if c in detected_at), default=None)
        if detection is None:
            continue
        mttd.append((detection - entry["first_event"]).total_seconds())

        containment = min((executed_at[c] for c in cases if c in executed_at), default=None)
        if containment is not None:
            mttr.append((containment - detection).total_seconds())

        restored = max((recovered_at[c] for c in cases if c in recovered_at), default=None)
        if restored is not None:
            recovery.append((restored - detection).total_seconds())

    latency = {
        "mttd_seconds": _mean_or_none(mttd),
        "mttr_seconds": _mean_or_none(mttr),
        "time_to_recovery_seconds": _mean_or_none(recovery),
        "incidents_with_detection": len(mttd),
        "incidents_with_containment": len(mttr),
    }

    # -- analyst effort, also from the log -------------------------------
    detections = [r for r in records if r.event is AuditEvent.DETECTED]
    manual_triage = [r for r in detections if r.actor == ANALYST_ACTOR]
    approvals = [
        r for r in records
        if r.event in (AuditEvent.APPROVED, AuditEvent.REJECTED) and r.actor == ANALYST_ACTOR
    ]
    recoveries = [r for r in records if r.event is AuditEvent.ROLLED_BACK and r.actor == ANALYST_ACTOR]
    auto_approvals = [r for r in records if r.event is AuditEvent.AUTO_APPROVED]

    # A human reviews every case that is opened, in either arm. The difference
    # is how many cases each arm opens for the same stream.
    total_steps = len(detections) + len(approvals) + len(recoveries)
    divisor = len(gt_incidents) or 1
    effort = {
        "case_reviews": len(detections),
        "manual_triage_steps": len(manual_triage),
        "approval_decisions": len(approvals),
        "auto_approved_actions": len(auto_approvals),
        "recovery_decisions": len(recoveries),
        "total_analyst_steps": total_steps,
        "steps_per_incident": total_steps / divisor,
    }

    # -- action mix, as a diagnostic for the approval policy -------------
    recommended = [r for r in records if r.event is AuditEvent.RECOMMENDED]
    tier_counts: dict[str, int] = {}
    for record in recommended:
        tier = record.risk_tier.value if record.risk_tier else "unknown"
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
    noops = [
        r for r in records
        if r.event is AuditEvent.EXECUTED and r.execution_status == "noop"
    ]
    decisions = len(approvals) + len(auto_approvals)
    actions_block = {
        "recommended": len(recommended),
        "by_risk_tier": tier_counts,
        "deduplicated_noops": len(noops),
        "auto_approved": len(auto_approvals),
        "human_approved": len(approvals),
        # Share of approval *decisions* that reached a human. The denominator is
        # decisions rather than proposals on purpose: re-proposing containment
        # for a target already contained is a noop, not a second decision, and
        # counting it would make the auto-approval policy look as though it had
        # applied when it never ran. 1.0 means it never applied, which is worth
        # knowing before reading anything into an MTTR comparison.
        "share_requiring_human": (len(approvals) / decisions) if decisions else 0.0,
    }

    verification = run.audit.verify()
    audit_block = {
        "records": len(records),
        "chain_ok": bool(verification),
        "records_checked": verification.checked,
        "problems": list(verification.problems),
    }

    return ArmMetrics(
        arm=run.arm,
        triage_oracle=run.triage_oracle,
        measures_detection_quality=run.measures_detection_quality,
        alert_level=alert_level,
        incident_level=incident_level,
        workload=workload,
        latency=latency,
        effort=effort,
        actions=actions_block,
        audit=audit_block,
    )


def _first_timestamp(
    records: Sequence[AuditRecord],
    event: AuditEvent,
    *,
    predicate: Any = None,
) -> dict[str, datetime]:
    """Earliest timestamp of `event` per case id."""
    out: dict[str, datetime] = {}
    for record in records:
        if record.event is not event or not record.investigation_id:
            continue
        if predicate is not None and not predicate(record):
            continue
        current = out.get(record.investigation_id)
        if current is None or record.timestamp < current:
            out[record.investigation_id] = record.timestamp
    return out


def _last_timestamp(records: Sequence[AuditRecord], event: AuditEvent) -> dict[str, datetime]:
    """Latest timestamp of `event` per case id."""
    out: dict[str, datetime] = {}
    for record in records:
        if record.event is not event or not record.investigation_id:
            continue
        current = out.get(record.investigation_id)
        if current is None or record.timestamp > current:
            out[record.investigation_id] = record.timestamp
    return out


def _mean_or_none(values: Sequence[float]) -> Optional[float]:
    return float(statistics.fmean(values)) if values else None


# ── Head-to-head comparison and multi-seed aggregation ──────────────────────


def compare_arms(baseline: ArmMetrics, heimdall: ArmMetrics) -> dict[str, Any]:
    """Ratios a reader actually wants, with no division-by-zero surprises."""
    return {
        "alert_reduction_ratio": _reduction(
            baseline.workload["cases_presented"], heimdall.workload["cases_presented"]
        ),
        "analyst_step_reduction_ratio": _reduction(
            baseline.effort["total_analyst_steps"], heimdall.effort["total_analyst_steps"]
        ),
        "mttd_speedup": _speedup(baseline.latency["mttd_seconds"], heimdall.latency["mttd_seconds"]),
        "mttr_speedup": _speedup(baseline.latency["mttr_seconds"], heimdall.latency["mttr_seconds"]),
        "mttd_seconds_saved": _delta(
            baseline.latency["mttd_seconds"], heimdall.latency["mttd_seconds"]
        ),
        "mttr_seconds_saved": _delta(
            baseline.latency["mttr_seconds"], heimdall.latency["mttr_seconds"]
        ),
        "false_case_rate_delta": (
            heimdall.incident_level["false_case_rate"] - baseline.incident_level["false_case_rate"]
        ),
    }


def _reduction(before: float, after: float) -> Optional[float]:
    if not before:
        return None
    return 1.0 - (after / before)


def _speedup(before: Optional[float], after: Optional[float]) -> Optional[float]:
    if before is None or after is None or after <= 0:
        return None
    return before / after


def _delta(before: Optional[float], after: Optional[float]) -> Optional[float]:
    if before is None or after is None:
        return None
    return before - after


def summarise(values: Sequence[Optional[float]]) -> dict[str, Any]:
    """Mean, standard deviation and range over seeds, ignoring missing values.

    ``std`` is the sample standard deviation and is ``0.0`` for a single seed --
    reported rather than omitted so a one-seed run is visibly a one-seed run.
    """
    present = [float(v) for v in values if v is not None]
    if not present:
        return {"mean": None, "std": None, "min": None, "max": None, "n": 0}
    return {
        "mean": float(statistics.fmean(present)),
        "std": float(statistics.stdev(present)) if len(present) > 1 else 0.0,
        "min": min(present),
        "max": max(present),
        "n": len(present),
    }


def aggregate_over_seeds(per_seed: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Collapse a list of identically shaped metric dicts into mean/std leaves."""
    if not per_seed:
        return {}
    return _aggregate_node(list(per_seed))


def _aggregate_node(nodes: list[Any]) -> Any:
    first = nodes[0]
    if isinstance(first, dict):
        return {key: _aggregate_node([node.get(key) for node in nodes]) for key in first}
    if isinstance(first, bool) or first is None or isinstance(first, (int, float)):
        numeric = [n for n in nodes if isinstance(n, (int, float)) and not isinstance(n, bool)]
        if numeric or all(n is None for n in nodes):
            return summarise([n if isinstance(n, (int, float)) and not isinstance(n, bool) else None
                              for n in nodes])
        # Booleans and other non-numeric leaves: report them only if unanimous.
        unique = {str(n) for n in nodes}
        return first if len(unique) == 1 else sorted(unique)
    if isinstance(first, list):
        return first if all(n == first for n in nodes) else [n for node in nodes for n in (node or [])]
    unique = {str(n) for n in nodes}
    return first if len(unique) == 1 else sorted(unique)
