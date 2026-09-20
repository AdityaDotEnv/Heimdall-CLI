"""Tests for predictive trend analysis.

``test_backtest_over_seven_days_flags_the_known_incident`` is the acceptance
test: a week of ordinary traffic with one brute-force campaign injected into
it, replayed hour by hour, asserting the campaign is caught and that ordinary
days are not.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

import pytest

from src.models.alert import Alert, Severity
from src.models.trend_alert import TrendAlert, TrendSeverity
from src.trends.aggregation import (
    DEFAULT_WINDOWS,
    MIN_ENTITIES_FOR_SIGMA,
    aggregate,
    aggregate_window,
    alerts_in_window,
    max_possible_z,
)
from src.trends.analyzer import TREND_PROMPT, TrendAnalyzer, backtest

UTC = timezone.utc
NOW = datetime(2024, 3, 14, 12, 0, tzinfo=UTC)

# The estate's ordinary source IPs. Enough of them that the 2-sigma test is
# arithmetically able to fire -- see test_two_sigma_cannot_fire_below_six_entities.
BASELINE_IPS = [f"10.0.0.{n}" for n in range(1, 13)]
INCIDENT_IP = "203.0.113.77"


def alert(minutes_ago: float, source_ip: str, *, alert_id: str | None = None, description: str = "auth failure") -> Alert:
    return Alert(
        id=alert_id or f"a-{source_ip}-{minutes_ago}-{random.random():.9f}",
        ts=NOW - timedelta(minutes=minutes_ago),
        severity=Severity.MEDIUM,
        rule_id="5710",
        rule_description=description,
        source_ip=source_ip,
        agent_name="web-01",
    )


@pytest.fixture
def quiet_estate() -> list[Alert]:
    """Twelve IPs, one or two alerts each in the last hour: no outlier."""
    random.seed(7)
    return [alert(random.uniform(1, 55), ip) for ip in BASELINE_IPS for _ in range(2)]


@pytest.fixture
def spiking_estate(quiet_estate) -> list[Alert]:
    """The same estate plus one IP hammering it."""
    return quiet_estate + [alert(random.uniform(1, 55), INCIDENT_IP) for _ in range(60)]


class StubLLM:
    def __init__(self, text: str = '{"narrative": "Para one.\\n\\nPara two."}', fail: bool = False):
        self.text, self.fail, self.prompts = text, fail, []

    def generate(self, prompt, model, **kwargs):
        self.prompts.append(prompt)
        if self.fail:
            raise RuntimeError("ollama unreachable")
        return type("R", (), {"text": self.text})()


# --------------------------------------------------------------------------- #
# AC1: sliding-window aggregation over 1h / 6h / 24h                            #
# --------------------------------------------------------------------------- #


def test_aggregate_produces_the_three_required_windows(spiking_estate):
    results = aggregate(spiking_estate, ended_at=NOW)
    assert [r.stats.window for r in results] == ["1h", "6h", "24h"]
    assert [r.stats.window_seconds for r in results] == [3600, 21600, 86400]


def test_window_bounds_are_half_open_so_adjacent_windows_do_not_double_count():
    """An alert exactly on the boundary belongs to one window, not both."""
    on_edge = alert(60, "10.0.0.1")  # exactly 1h before NOW
    inside = alert(59.9, "10.0.0.1")

    in_hour = alerts_in_window([on_edge, inside], ended_at=NOW, window_seconds=3600)
    assert on_edge in in_hour, "the window start is inclusive"
    assert inside in in_hour

    at_end = alert(0, "10.0.0.1")  # exactly NOW
    assert at_end not in alerts_in_window([at_end], ended_at=NOW, window_seconds=3600)


def test_volume_is_counted_per_source_ip(spiking_estate):
    result = aggregate_window(spiking_estate, ended_at=NOW, window="1h", window_seconds=3600)
    by_entity = {v.entity: v.count for v in result.volumes}

    assert by_entity[INCIDENT_IP] == 60
    assert all(by_entity[ip] == 2 for ip in BASELINE_IPS)


def test_alerts_without_a_source_ip_count_toward_volume_but_not_an_entity():
    anonymous = Alert(id="anon", ts=NOW - timedelta(minutes=5), severity=Severity.LOW)
    result = aggregate_window([anonymous, alert(5, "10.0.0.1")], ended_at=NOW, window="1h", window_seconds=3600)

    assert result.stats.total_alerts == 2
    assert result.stats.entity_count == 1
    assert any("carried no source IP" in n for n in result.notes)


def test_a_longer_window_subsumes_a_shorter_one():
    spread = [alert(30, "10.0.0.1"), alert(200, "10.0.0.1"), alert(1000, "10.0.0.1")]
    counts = {r.stats.window: r.stats.total_alerts for r in aggregate(spread, ended_at=NOW)}

    assert counts["1h"] == 1 and counts["6h"] == 2 and counts["24h"] == 3


# --------------------------------------------------------------------------- #
# AC2: anomaly threshold at mean + 2 sigma                                      #
# --------------------------------------------------------------------------- #


def test_a_spiking_ip_exceeds_the_threshold(spiking_estate):
    result = aggregate_window(spiking_estate, ended_at=NOW, window="1h", window_seconds=3600)
    flagged = [v.entity for v in result.volumes if v.exceeds_threshold]

    assert flagged == [INCIDENT_IP]
    assert result.stats.threshold == pytest.approx(result.stats.mean + 2 * result.stats.stdev, rel=1e-3)


def test_a_quiet_estate_flags_nothing(quiet_estate):
    result = aggregate_window(quiet_estate, ended_at=NOW, window="1h", window_seconds=3600)
    assert [v for v in result.volumes if v.exceeds_threshold] == []


@pytest.mark.parametrize("n,expected", [(3, 1.414), (5, 2.0), (6, 2.236), (10, 3.0)])
def test_max_possible_z_is_sqrt_n_minus_one(n, expected):
    assert max_possible_z(n) == pytest.approx(expected, abs=1e-3)


def test_two_sigma_cannot_fire_below_six_entities():
    """With n values the largest achievable z-score is sqrt(n-1), so under six
    source IPs no volume can exceed mean + 2 sigma however extreme it is. The
    window must say so rather than reporting a silent all-clear."""
    tiny = [alert(5, "10.0.0.1") for _ in range(500)] + [alert(5, f"10.0.0.{n}") for n in range(2, 5)]
    result = aggregate_window(tiny, ended_at=NOW, window="1h", window_seconds=3600)

    assert result.stats.entity_count == 4
    assert [v for v in result.volumes if v.exceeds_threshold] == []
    assert any("cannot fire" in n for n in result.notes), "an inert test must not look like an all-clear"


def test_identical_volumes_have_no_spread_to_judge_against():
    flat = [alert(5, ip) for ip in BASELINE_IPS for _ in range(3)]
    result = aggregate_window(flat, ended_at=NOW, window="1h", window_seconds=3600)

    assert result.stats.stdev == 0.0
    assert [v for v in result.volumes if v.exceeds_threshold] == []
    assert any("no spread" in n for n in result.notes)


def test_sigma_is_configurable(spiking_estate):
    strict = aggregate_window(spiking_estate, ended_at=NOW, window="1h", window_seconds=3600, sigma=10.0)
    assert [v for v in strict.volumes if v.exceeds_threshold] == []


# --------------------------------------------------------------------------- #
# AC3: the LLM prompt                                                           #
# --------------------------------------------------------------------------- #


def test_prompt_asks_the_required_question():
    assert "Based on these trends, what threats should the team anticipate?" in TREND_PROMPT


def test_prompt_carries_the_figures_and_forbids_inventing_more(spiking_estate):
    llm = StubLLM()
    TrendAnalyzer(llm_client=llm).analyze(spiking_estate, ended_at=NOW)
    prompt = llm.prompts[0]

    assert INCIDENT_IP in prompt
    assert "1h:" in prompt and "24h:" in prompt
    assert "do not invent" in prompt.lower()


def test_narrative_is_attached_when_the_model_answers(spiking_estate):
    trend = TrendAnalyzer(llm_client=StubLLM()).analyze(spiking_estate, ended_at=NOW)
    assert trend.narrative == "Para one.\n\nPara two."


def test_a_failing_model_does_not_cost_the_statistics(spiking_estate):
    trend = TrendAnalyzer(llm_client=StubLLM(fail=True)).analyze(spiking_estate, ended_at=NOW)

    assert trend.narrative is None
    assert trend.anomalies and trend.watchlist
    assert trend.severity is not TrendSeverity.INFO


def test_bare_prose_from_the_model_is_accepted(spiking_estate):
    trend = TrendAnalyzer(llm_client=StubLLM(text="Just prose.")).analyze(spiking_estate, ended_at=NOW)
    assert trend.narrative == "Just prose."


# --------------------------------------------------------------------------- #
# AC4: TrendAlert with severity and a watchlist                                 #
# --------------------------------------------------------------------------- #


def test_analyze_returns_a_trend_alert_with_severity_and_watchlist(spiking_estate):
    trend = TrendAnalyzer().analyze(spiking_estate, ended_at=NOW)

    assert isinstance(trend, TrendAlert)
    assert trend.severity in set(TrendSeverity)
    assert trend.severity is not TrendSeverity.INFO
    assert INCIDENT_IP in [w.value for w in trend.watchlist if w.indicator_type == "ip"]
    assert trend.title and INCIDENT_IP in trend.title


def test_no_anomalies_yields_an_informational_trend(quiet_estate):
    trend = TrendAnalyzer().analyze(quiet_estate, ended_at=NOW)

    assert trend.severity is TrendSeverity.INFO
    assert trend.anomalies == [] and trend.watchlist == []
    assert "No emerging" in trend.title


def test_severity_rises_with_how_far_past_the_threshold_the_spike_sits(quiet_estate):
    analyzer = TrendAnalyzer()
    mild = quiet_estate + [alert(30, INCIDENT_IP) for _ in range(8)]
    extreme = quiet_estate + [alert(30, INCIDENT_IP) for _ in range(400)]

    order = [TrendSeverity.INFO, TrendSeverity.ELEVATED, TrendSeverity.HIGH, TrendSeverity.CRITICAL]
    mild_sev = analyzer.analyze(mild, ended_at=NOW).severity
    extreme_sev = analyzer.analyze(extreme, ended_at=NOW).severity
    assert order.index(extreme_sev) >= order.index(mild_sev)


def test_watchlist_includes_domains_only_from_anomalous_sources(quiet_estate):
    noisy = [
        alert(20, INCIDENT_IP, description="beacon to evil-c2.test observed") for _ in range(60)
    ]
    benign = [alert(20, "10.0.0.1", description="update from ordinary-cdn.test")]
    trend = TrendAnalyzer().analyze(quiet_estate + noisy + benign, ended_at=NOW)

    domains = [w.value for w in trend.watchlist if w.indicator_type == "domain"]
    assert "evil-c2.test" in domains
    assert "ordinary-cdn.test" not in domains, "the estate's ordinary traffic must not fill the watchlist"


def test_watchlist_entries_explain_why_they_were_chosen(spiking_estate):
    trend = TrendAnalyzer().analyze(spiking_estate, ended_at=NOW)
    entry = next(w for w in trend.watchlist if w.value == INCIDENT_IP)

    assert "sigma above the mean" in entry.reason
    assert entry.observed_count > 0


def test_ipv4_literals_are_not_mislabelled_as_domains(quiet_estate):
    noisy = [alert(20, INCIDENT_IP, description="connection to 198.51.100.4 refused") for _ in range(60)]
    trend = TrendAnalyzer().analyze(quiet_estate + noisy, ended_at=NOW)

    assert "198.51.100.4" not in [w.value for w in trend.watchlist if w.indicator_type == "domain"]


def test_trend_alert_rejects_a_naive_timestamp():
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        TrendAlert(id="t", generated_at=datetime(2024, 3, 14, 12, 0), severity=TrendSeverity.INFO, title="x")


def test_trend_alert_serialises_for_storage_and_transport(spiking_estate):
    trend = TrendAnalyzer().analyze(spiking_estate, ended_at=NOW)
    payload = json.loads(trend.model_dump_json())

    assert payload["severity"] in {s.value for s in TrendSeverity}
    assert payload["watchlist"] and payload["windows"]
    assert TrendAlert.model_validate(payload).id == trend.id


# --------------------------------------------------------------------------- #
# AC5: backtest over 7 days, with a known incident                              #
# --------------------------------------------------------------------------- #


@pytest.fixture
def seven_days_with_an_incident() -> tuple[list[Alert], datetime]:
    """A week of ordinary traffic with a brute-force campaign on day 5.

    The baseline is deliberately noisy -- each IP's hourly volume varies -- so
    a detector that fires on any variation at all would flag the quiet days
    too, and the assertions below would catch that.
    """
    random.seed(1337)
    end = datetime(2024, 3, 14, 0, 0, tzinfo=UTC)
    start = end - timedelta(days=7)
    incident_start = start + timedelta(days=5, hours=2)

    alerts: list[Alert] = []
    hour = start
    while hour < end:
        for ip in BASELINE_IPS:
            for _ in range(random.randint(0, 3)):
                offset = timedelta(minutes=random.uniform(0, 59))
                alerts.append(
                    Alert(
                        id=f"bg-{ip}-{hour.isoformat()}-{random.random():.9f}",
                        ts=hour + offset,
                        severity=Severity.LOW,
                        rule_id="1002",
                        rule_description="routine auth failure",
                        source_ip=ip,
                        agent_name="web-01",
                    )
                )
        hour += timedelta(hours=1)

    # The known incident: a three-hour credential-stuffing burst.
    for minute in range(180):
        alerts.append(
            Alert(
                id=f"incident-{minute}",
                ts=incident_start + timedelta(minutes=minute),
                severity=Severity.HIGH,
                rule_id="5710",
                rule_description="SSH brute force from stuffing-host.test",
                source_ip=INCIDENT_IP,
                agent_name="web-01",
            )
        )
    return alerts, end


def test_backtest_over_seven_days_flags_the_known_incident(seven_days_with_an_incident):
    alerts, end = seven_days_with_an_incident
    fired = backtest(alerts, days=7, step_hours=1, ended_at=end)

    assert fired, "the backtest produced no trend alerts at all"

    flagged_entities = {entity for trend in fired for entity in trend.anomalous_entities}
    assert INCIDENT_IP in flagged_entities, "the known incident was not flagged"

    incident_trends = [t for t in fired if INCIDENT_IP in t.anomalous_entities]
    assert incident_trends[0].severity is not TrendSeverity.INFO
    assert INCIDENT_IP in [
        w.value for w in incident_trends[0].watchlist if w.indicator_type == "ip"
    ]


def test_backtest_does_not_flag_the_incident_before_it_happens(seven_days_with_an_incident):
    """A detection credited to data that had not arrived yet is not a detection."""
    alerts, end = seven_days_with_an_incident
    incident_start = min(a.ts for a in alerts if a.source_ip == INCIDENT_IP)

    fired = backtest(alerts, days=7, step_hours=1, ended_at=end)
    early = [t for t in fired if INCIDENT_IP in t.anomalous_entities and t.generated_at <= incident_start]

    assert early == [], "the incident IP was flagged before its first alert existed"


def test_backtest_leaves_the_quiet_days_alone(seven_days_with_an_incident):
    alerts, end = seven_days_with_an_incident
    incident_start = min(a.ts for a in alerts if a.source_ip == INCIDENT_IP)
    before = [a for a in alerts if a.ts < incident_start]

    fired = backtest(before, days=7, step_hours=1, ended_at=incident_start)
    baseline_noise = {e for t in fired for e in t.anomalous_entities}

    assert INCIDENT_IP not in baseline_noise
    # Ordinary variation may produce the odd flag, but not a constant stream.
    assert len(fired) < 24, f"baseline traffic fired {len(fired)} trends; the detector is too twitchy"


def test_backtest_skips_narrative_generation(seven_days_with_an_incident):
    """Calling a model once per hour would dominate runtime without changing
    whether the statistics catch the incident."""
    alerts, end = seven_days_with_an_incident
    llm = StubLLM()
    backtest(alerts, days=2, step_hours=6, analyzer=TrendAnalyzer(llm_client=llm), ended_at=end)

    assert llm.prompts == []


def test_backtest_on_empty_history_returns_nothing():
    assert backtest([], days=7) == []
