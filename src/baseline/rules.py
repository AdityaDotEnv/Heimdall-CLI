"""A deliberately simple rule-based SOC baseline (issue #119, TG#4).

The challenge asks for quantified results against a manual or rule-based
baseline. A baseline that is secretly clever proves nothing, and one that is
artificially stupid proves less -- so this is modelled on what a small SOC
running Wazuh out of the box genuinely does:

* alert on anything at or above a severity level,
* add a few static rules for the patterns everyone writes a rule for
  (failed-login bursts, threat-intel IP hits, logins outside office hours),
* subscribe to a threat-intel feed, and
* require an analyst to approve every containment action.

Three properties are deliberate, because they are the properties that make the
comparison mean something:

**No correlation.** Each alert is its own ticket. Twenty-five failed logins
from one address are twenty-five things on the queue, not one incident. This
is where alert-reduction numbers come from, and it is a real, measurable cost
of not correlating rather than a handicap invented for the chart.

**No ML, and no reading the answer sheet.** The rules see exactly the
normalised ``Alert`` fields Heimdall sees. The evaluation labels on generated
events live under a separate key that nothing in this module touches.

**Every action needs a human.** The baseline has no notion of a risk tier it
is willing to auto-approve, so analyst response time lands on the critical
path of every single containment. That is the dominant term in baseline MTTR
and it should be visible as such.

The rules are stateful (the failed-login window needs memory), so a harness
that scores several runs must call :meth:`RuleBaseline.reset` between them.
"""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, time
from typing import Iterable, Optional

from src.models.alert import Alert
from src.models.response_action import ActionType, RecommendedAction, RiskTier
from src.response.actions import risk_tier_for

logger = logging.getLogger(__name__)


# ── Rule catalogue ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class RuleDefinition:
    """One baseline rule, described well enough to be reproduced by hand.

    The acceptance criteria require the baseline's rules to be listed so the
    comparison is fair and reproducible, so the catalogue is data rather than
    prose in a docstring: the report generator prints it straight out.
    """

    name: str
    summary: str
    #: What a real SOC is approximating with this rule, and what it misses.
    rationale: str


BASELINE_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        name="severity-threshold",
        summary="Escalate any alert whose Wazuh rule level is >= the configured threshold (default 10).",
        rationale=(
            "The default posture of almost every Wazuh deployment. It catches loud attacks "
            "immediately and says nothing about quiet ones, and it fires once per alert, so a "
            "noisy multi-stage attack arrives as a pile of separate tickets."
        ),
    ),
    RuleDefinition(
        name="failed-login-burst",
        summary=(
            "Escalate when one source IP produces >= N failed-authentication alerts "
            "within a sliding window (default 5 in 300s)."
        ),
        rationale=(
            "The canonical hand-written SOC rule. It is a count, not a correlation: it links "
            "failed logins to each other but not to whatever the attacker does after one succeeds."
        ),
    ),
    RuleDefinition(
        name="known-bad-ip",
        summary="Escalate when the source or destination IP appears in the configured threat-intel feed.",
        rationale=(
            "Models a SOC subscribing to an IP reputation feed. Strong on known infrastructure "
            "and blind to anything not already on a list, which is the usual failure mode."
        ),
    ),
    RuleDefinition(
        name="off-hours-login",
        summary=(
            "Escalate successful authentication outside configured business hours "
            "(default 08:00-18:00 UTC, Monday to Friday)."
        ),
        rationale=(
            "A cheap proxy for 'this looks unusual'. It is also the baseline's main source of "
            "false positives, because legitimate out-of-hours work looks identical to it."
        ),
    ),
)


#: Wazuh rule IDs the baseline treats as a failed authentication. Kept narrow
#: and explicit: a rule that guesses from free text would be doing a sort of
#: inference the baseline is supposed not to have.
FAILED_AUTH_RULE_IDS: frozenset[str] = frozenset({
    "5503",  # PAM: user login failed
    "5551",  # sshd: insecure connection attempt
    "5710",  # sshd: attempt to login using a non-existent user
    "5716",  # sshd: authentication failed
    "5760",  # sshd: authentication failure (brute force precursor)
    "18152",  # Windows: multiple failed logons
})

#: Rule IDs that represent a *successful* authentication, for the off-hours rule.
AUTH_SUCCESS_RULE_IDS: frozenset[str] = frozenset({
    "5501",  # PAM: login session opened
    "5715",  # sshd: authentication success
    "4624",  # Windows: successful logon
})


# ── Configuration ───────────────────────────────────────────────────────────


@dataclass
class BaselineConfig:
    """Tunables for the baseline, all with documented defaults.

    Defaults are chosen to be defensible rather than flattering in either
    direction: level 10 is Wazuh's own "this needs attention" boundary, and
    5 failures in 5 minutes is the threshold most published SSH brute-force
    rules use.
    """

    level_threshold: int = 10
    failed_login_threshold: int = 5
    failed_login_window_seconds: int = 300
    business_hours_start: time = time(8, 0)
    business_hours_end: time = time(18, 0)
    #: Weekdays counted as business days (0 = Monday, as per ``datetime.weekday``).
    business_days: frozenset[int] = frozenset({0, 1, 2, 3, 4})
    #: Threat-intel feed. Supplied by the harness, never derived from labels.
    known_bad_ips: frozenset[str] = field(default_factory=frozenset)
    #: Level at or above which the fixed playbook also isolates the host.
    isolation_level: int = 12


# ── Verdict ─────────────────────────────────────────────────────────────────


@dataclass
class BaselineVerdict:
    """What the baseline concluded about one alert."""

    alert_id: str
    escalate: bool
    matched_rules: list[str] = field(default_factory=list)
    rationale: str = ""

    def __bool__(self) -> bool:
        return self.escalate


# ── Engine ──────────────────────────────────────────────────────────────────


class RuleBaseline:
    """Severity thresholds plus static rules, with a fixed manual playbook.

    Usage is one call per alert, in timestamp order::

        baseline = RuleBaseline(BaselineConfig(known_bad_ips=feed))
        for alert in stream:
            verdict = baseline.evaluate(alert)
            if verdict:
                actions = baseline.playbook(alert, verdict)

    Order matters because the failed-login rule is a sliding window over
    what it has already seen.
    """

    def __init__(self, config: Optional[BaselineConfig] = None) -> None:
        self.config = config or BaselineConfig()
        self._failed_logins: dict[str, deque[datetime]] = defaultdict(deque)

    # -- lifecycle ------------------------------------------------------

    def reset(self) -> None:
        """Forget sliding-window state, so the next run starts clean."""
        self._failed_logins.clear()

    @staticmethod
    def describe() -> tuple[RuleDefinition, ...]:
        """The rule catalogue, for the comparison report."""
        return BASELINE_RULES

    # -- evaluation -----------------------------------------------------

    def evaluate(self, alert: Alert) -> BaselineVerdict:
        """Apply every rule to `alert` and return the combined verdict."""
        matched: list[str] = []
        reasons: list[str] = []

        if self._severity_threshold(alert):
            matched.append("severity-threshold")
            reasons.append(f"rule level {alert.severity_raw} >= {self.config.level_threshold}")

        burst = self._failed_login_burst(alert)
        if burst is not None:
            matched.append("failed-login-burst")
            reasons.append(
                f"{burst} failed authentications from {alert.source_ip} "
                f"within {self.config.failed_login_window_seconds}s"
            )

        bad_ip = self._known_bad_ip(alert)
        if bad_ip is not None:
            matched.append("known-bad-ip")
            reasons.append(f"{bad_ip} is on the threat-intel feed")

        if self._off_hours_login(alert):
            matched.append("off-hours-login")
            reasons.append(f"successful authentication at {alert.ts.isoformat()} is outside business hours")

        return BaselineVerdict(
            alert_id=alert.id,
            escalate=bool(matched),
            matched_rules=matched,
            rationale="; ".join(reasons),
        )

    # -- individual rules -----------------------------------------------

    def _severity_threshold(self, alert: Alert) -> bool:
        return (alert.severity_raw or 0) >= self.config.level_threshold

    def _failed_login_burst(self, alert: Alert) -> Optional[int]:
        """Count of failures in the window if this alert closes it, else None.

        State is keyed on source IP because that is the only grouping a rule
        of this kind can do without a correlation engine behind it.
        """
        if not self._is_failed_auth(alert) or not alert.source_ip:
            return None

        window = self._failed_logins[alert.source_ip]
        window.append(alert.ts)

        cutoff = alert.ts.timestamp() - self.config.failed_login_window_seconds
        while window and window[0].timestamp() < cutoff:
            window.popleft()

        if len(window) >= self.config.failed_login_threshold:
            return len(window)
        return None

    def _known_bad_ip(self, alert: Alert) -> Optional[str]:
        feed = self.config.known_bad_ips
        if not feed:
            return None
        for candidate in (alert.source_ip, alert.dest_ip):
            if candidate and candidate in feed:
                return candidate
        return None

    def _off_hours_login(self, alert: Alert) -> bool:
        if not self._is_auth_success(alert):
            return False
        ts = alert.ts
        if ts.weekday() not in self.config.business_days:
            return True
        return not (self.config.business_hours_start <= ts.time() < self.config.business_hours_end)

    def _is_failed_auth(self, alert: Alert) -> bool:
        return (alert.rule_id or "") in FAILED_AUTH_RULE_IDS

    def _is_auth_success(self, alert: Alert) -> bool:
        return (alert.rule_id or "") in AUTH_SUCCESS_RULE_IDS

    # -- fixed playbook --------------------------------------------------

    def playbook(self, alert: Alert, verdict: BaselineVerdict) -> list[RecommendedAction]:
        """The baseline's static response plan for an escalated alert.

        There is no judgement here by design -- the same alert shape always
        produces the same actions, and every one of them is marked as needing
        approval, because the baseline has no policy for acting alone.
        """
        if not verdict.escalate:
            return []

        approval_reasons = ["baseline playbook requires analyst approval for every containment action"]
        actions: list[RecommendedAction] = []

        if alert.source_ip:
            actions.append(
                self._action(
                    ActionType.BLOCK_IP, alert.source_ip,
                    rationale=f"{alert.source_ip} is the source of an alert matching {', '.join(verdict.matched_rules)}",
                    alert=alert, approval_reasons=approval_reasons,
                )
            )

        host = alert.agent_name or alert.agent_id
        if host and (alert.severity_raw or 0) >= self.config.isolation_level:
            actions.append(
                self._action(
                    ActionType.ISOLATE_HOST, str(host),
                    rationale=f"{host} raised a level {alert.severity_raw} alert, at or above the isolation threshold",
                    alert=alert, approval_reasons=approval_reasons,
                )
            )

        if alert.user and {"failed-login-burst", "known-bad-ip"} & set(verdict.matched_rules):
            actions.append(
                self._action(
                    ActionType.DISABLE_ACCOUNT, alert.user,
                    rationale=f"{alert.user} was targeted by activity matching {', '.join(verdict.matched_rules)}",
                    alert=alert, approval_reasons=approval_reasons,
                )
            )

        return actions

    @staticmethod
    def _action(
        action: ActionType,
        target: str,
        *,
        rationale: str,
        alert: Alert,
        approval_reasons: list[str],
    ) -> RecommendedAction:
        return RecommendedAction(
            action=action,
            target=target,
            risk_tier=risk_tier_for(action, target),
            rationale=rationale,
            mitre_refs=list(alert.mitre_techniques or []),
            requires_approval=True,
            approval_reasons=list(approval_reasons),
        )


def feed_from_ips(ips: Iterable[str]) -> frozenset[str]:
    """Build a threat-intel feed from an iterable, dropping blanks."""
    return frozenset(ip for ip in ips if ip)
