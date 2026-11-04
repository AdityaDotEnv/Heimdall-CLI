"""The rule baseline (issue #119, TG#4).

These tests pin the baseline's behaviour because the comparison is only fair if
the control arm stays what it claims to be. A baseline that quietly gained
correlation, or lost a rule, would move every number in the report without
anything else changing.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from src.baseline.rules import (
    BASELINE_RULES,
    BaselineConfig,
    RuleBaseline,
    feed_from_ips,
)
from src.models.alert import Alert, Severity
from src.models.response_action import ActionType

# Monday 2026-01-05, 10:00 UTC: inside the default business hours.
BUSINESS_HOURS = datetime(2026, 1, 5, 10, 0, tzinfo=timezone.utc)


def make_alert(
    *,
    id: str = "a1",
    ts: datetime | None = None,
    level: int = 5,
    rule_id: str = "5503",
    source_ip: str | None = "198.51.100.77",
    dest_ip: str | None = None,
    user: str | None = "alice",
    agent_name: str | None = "wk-01",
) -> Alert:
    return Alert(
        id=id,
        ts=ts or BUSINESS_HOURS,
        severity=Severity.HIGH if level >= 10 else Severity.LOW,
        severity_raw=level,
        rule_id=rule_id,
        rule_description="synthetic test alert",
        agent_id="001",
        agent_name=agent_name,
        source_ip=source_ip,
        dest_ip=dest_ip,
        user=user,
    )


# ── Severity threshold ──────────────────────────────────────────────────────


@pytest.mark.parametrize("level,expected", [(9, False), (10, True), (14, True)])
def test_severity_threshold_fires_at_the_configured_level(level, expected):
    baseline = RuleBaseline(BaselineConfig(failed_login_threshold=99))
    verdict = baseline.evaluate(make_alert(level=level, rule_id="9999"))
    assert ("severity-threshold" in verdict.matched_rules) is expected


def test_missing_level_is_not_an_escalation():
    """An alert with no level must not escalate by accident."""
    baseline = RuleBaseline()
    alert = make_alert(rule_id="9999")
    alert.severity_raw = None
    assert not baseline.evaluate(alert).escalate


# ── Failed-login burst ──────────────────────────────────────────────────────


def test_failed_login_burst_needs_the_threshold_within_the_window():
    baseline = RuleBaseline(BaselineConfig(level_threshold=99, failed_login_threshold=5))
    verdicts = [
        baseline.evaluate(make_alert(id=f"a{i}", ts=BUSINESS_HOURS + timedelta(seconds=i)))
        for i in range(5)
    ]
    assert [("failed-login-burst" in v.matched_rules) for v in verdicts] == [
        False, False, False, False, True
    ]


def test_failed_login_window_expires():
    """Failures spread wider than the window never add up to a burst."""
    config = BaselineConfig(level_threshold=99, failed_login_threshold=3, failed_login_window_seconds=60)
    baseline = RuleBaseline(config)
    for i in range(6):
        verdict = baseline.evaluate(
            make_alert(id=f"a{i}", ts=BUSINESS_HOURS + timedelta(seconds=i * 120))
        )
        assert "failed-login-burst" not in verdict.matched_rules


def test_failed_login_window_is_per_source_ip():
    """Two attackers at two failures each are not one attacker at four."""
    config = BaselineConfig(level_threshold=99, failed_login_threshold=3)
    baseline = RuleBaseline(config)
    for i in range(2):
        for ip in ("198.51.100.1", "198.51.100.2"):
            verdict = baseline.evaluate(
                make_alert(id=f"{ip}-{i}", ts=BUSINESS_HOURS + timedelta(seconds=i), source_ip=ip)
            )
            assert "failed-login-burst" not in verdict.matched_rules


def test_reset_clears_the_sliding_window():
    config = BaselineConfig(level_threshold=99, failed_login_threshold=2)
    baseline = RuleBaseline(config)
    baseline.evaluate(make_alert(id="a0"))
    baseline.reset()
    verdict = baseline.evaluate(make_alert(id="a1", ts=BUSINESS_HOURS + timedelta(seconds=1)))
    assert "failed-login-burst" not in verdict.matched_rules


def test_non_auth_rules_do_not_feed_the_burst_counter():
    config = BaselineConfig(level_threshold=99, failed_login_threshold=2)
    baseline = RuleBaseline(config)
    for i in range(5):
        verdict = baseline.evaluate(
            make_alert(id=f"a{i}", rule_id="5711", ts=BUSINESS_HOURS + timedelta(seconds=i))
        )
        assert "failed-login-burst" not in verdict.matched_rules


# ── Threat-intel feed ───────────────────────────────────────────────────────


def test_known_bad_ip_matches_source_or_destination():
    config = BaselineConfig(level_threshold=99, failed_login_threshold=99,
                            known_bad_ips=feed_from_ips(["198.51.100.77"]))
    baseline = RuleBaseline(config)
    assert "known-bad-ip" in baseline.evaluate(make_alert(source_ip="198.51.100.77")).matched_rules
    assert "known-bad-ip" in baseline.evaluate(
        make_alert(id="a2", source_ip="10.0.0.1", dest_ip="198.51.100.77")
    ).matched_rules
    assert "known-bad-ip" not in baseline.evaluate(
        make_alert(id="a3", source_ip="10.0.0.1")
    ).matched_rules


def test_empty_feed_never_matches():
    baseline = RuleBaseline(BaselineConfig(level_threshold=99, failed_login_threshold=99))
    assert not baseline.evaluate(make_alert()).escalate


# ── Off-hours login ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "ts,expected",
    [
        (datetime(2026, 1, 5, 10, 0, tzinfo=timezone.utc), False),   # Monday 10:00
        (datetime(2026, 1, 5, 2, 30, tzinfo=timezone.utc), True),    # Monday 02:30
        (datetime(2026, 1, 5, 19, 0, tzinfo=timezone.utc), True),    # Monday 19:00
        (datetime(2026, 1, 3, 11, 0, tzinfo=timezone.utc), True),    # Saturday 11:00
    ],
)
def test_off_hours_login(ts, expected):
    baseline = RuleBaseline(BaselineConfig(level_threshold=99, failed_login_threshold=99))
    verdict = baseline.evaluate(make_alert(ts=ts, rule_id="5501", level=5))
    assert ("off-hours-login" in verdict.matched_rules) is expected


def test_off_hours_rule_only_considers_successful_auth():
    """A failed login out of hours is the burst rule's business, not this one."""
    baseline = RuleBaseline(BaselineConfig(level_threshold=99, failed_login_threshold=99))
    verdict = baseline.evaluate(
        make_alert(ts=datetime(2026, 1, 5, 2, 30, tzinfo=timezone.utc), rule_id="5503")
    )
    assert "off-hours-login" not in verdict.matched_rules


# ── Fixed playbook ──────────────────────────────────────────────────────────


def test_playbook_is_empty_without_an_escalation():
    baseline = RuleBaseline()
    alert = make_alert(level=1, rule_id="9999")
    assert baseline.playbook(alert, baseline.evaluate(alert)) == []


def test_every_baseline_action_requires_approval():
    """The baseline has no auto-approval policy. That is the point of it."""
    baseline = RuleBaseline(BaselineConfig(known_bad_ips=feed_from_ips(["198.51.100.77"])))
    alert = make_alert(level=14)
    actions = baseline.playbook(alert, baseline.evaluate(alert))
    assert actions
    assert all(action.requires_approval for action in actions)
    assert all(action.approval_reasons for action in actions)


def test_playbook_blocks_the_source_and_isolates_above_the_threshold():
    baseline = RuleBaseline()
    alert = make_alert(level=14)
    actions = {a.action for a in baseline.playbook(alert, baseline.evaluate(alert))}
    assert ActionType.BLOCK_IP in actions
    assert ActionType.ISOLATE_HOST in actions


def test_playbook_does_not_isolate_below_the_isolation_level():
    baseline = RuleBaseline(BaselineConfig(isolation_level=12))
    alert = make_alert(level=10)
    actions = {a.action for a in baseline.playbook(alert, baseline.evaluate(alert))}
    assert ActionType.BLOCK_IP in actions
    assert ActionType.ISOLATE_HOST not in actions


def test_account_is_disabled_only_for_credential_rules():
    """A loud alert alone is not evidence that an account is compromised."""
    baseline = RuleBaseline(BaselineConfig(failed_login_threshold=99))
    alert = make_alert(level=14, rule_id="9999")
    actions = {a.action for a in baseline.playbook(alert, baseline.evaluate(alert))}
    assert ActionType.DISABLE_ACCOUNT not in actions

    feed_baseline = RuleBaseline(
        BaselineConfig(failed_login_threshold=99, known_bad_ips=feed_from_ips(["198.51.100.77"]))
    )
    feed_alert = make_alert(level=14)
    feed_actions = {a.action for a in feed_baseline.playbook(feed_alert, feed_baseline.evaluate(feed_alert))}
    assert ActionType.DISABLE_ACCOUNT in feed_actions


def test_playbook_skips_targets_the_alert_does_not_name():
    """Targets come from alert fields; a missing field means no action."""
    baseline = RuleBaseline()
    alert = make_alert(level=14, source_ip=None, agent_name=None, user=None)
    alert.agent_id = None
    assert baseline.playbook(alert, baseline.evaluate(alert)) == []


# ── Documentation of the baseline itself ────────────────────────────────────


def test_every_rule_is_documented_for_the_report():
    """Acceptance criterion: the baseline's rules must be listed."""
    described = RuleBaseline.describe()
    assert {rule.name for rule in described} == {
        "severity-threshold", "failed-login-burst", "known-bad-ip", "off-hours-login",
    }
    assert described == BASELINE_RULES
    for rule in described:
        assert rule.summary and rule.rationale


def test_baseline_does_not_import_detection_or_reasoning():
    """The control arm must not benefit from the system it is a control for."""
    import src.baseline.rules as module

    source = module.__doc__ or ""
    assert "src.detection" not in source
    import inspect

    text = inspect.getsource(module)
    assert "from src.detection" not in text
    assert "from src.reasoning" not in text
