"""The dashboard metrics backend (issue #159, QoL#8).

The issue wants a GUI that shows *useful operational information from real
backend data*, so the test that matters most is that the dashboard counts the
same alerts the CLI does -- a dashboard that disagreed with `alerts` would be
worse than none. Every aggregate is checked against a store with known contents.

Counts are GROUP BY queries, not a fetch-and-tally, so they also have to hold on
a store larger than belongs in memory; one test uses a thousand-row store to
pin that.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.dashboard import (
    DashboardMetrics,
    get_store,
    router,
)
from src.models.alert import Alert, Severity
from src.wazuh.storage import AlertQuery, AlertStore

NOW = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)


def make_alert(i, *, severity=Severity.MEDIUM, source="wazuh", host="web-01",
               ts=None, demo=False):
    return Alert(
        id=f"alert-{i:05d}",
        ts=ts if ts is not None else NOW - timedelta(minutes=i),
        severity=severity,
        severity_raw={"critical": 14, "high": 12, "medium": 7, "low": 3, "info": 1}[severity.value],
        rule_id="5503",
        rule_description=f"event {i}",
        agent_id="001",
        agent_name=host,
        source_ip="198.51.100.5",
        source=("demo:" + source) if demo else source,
    )


@pytest.fixture
def store(tmp_path) -> AlertStore:
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'alerts.db'}")
    store.save_all([
        *[make_alert(i, severity=Severity.CRITICAL, host="dc-01") for i in range(3)],
        *[make_alert(100 + i, severity=Severity.HIGH, source="journalctl") for i in range(5)],
        *[make_alert(200 + i, severity=Severity.LOW, host="wk-09") for i in range(7)],
    ])
    return store


@pytest.fixture
def metrics(store) -> DashboardMetrics:
    return DashboardMetrics(store)


@pytest.fixture
def client(store, monkeypatch) -> TestClient:
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_store] = lambda: store
    return TestClient(app)


# ── Aggregation matches the store ───────────────────────────────────────────


def test_total_matches_the_store(metrics, store):
    assert metrics.overview().total_alerts == store.count() == 15


def test_severity_counts_match_direct_filters(metrics, store):
    by_sev = {c.severity: c.count for c in metrics.count_by_severity()}
    assert by_sev["critical"] == store.count(AlertQuery(severity="critical")) == 3
    assert by_sev["high"] == 5
    assert by_sev["low"] == 7


def test_severity_buckets_are_always_present_and_ordered(metrics):
    counts = metrics.count_by_severity()
    severities = [c.severity for c in counts[:5]]
    assert severities == ["critical", "high", "medium", "low", "info"]
    # medium and info are zero here, and still present rather than omitted.
    assert dict((c.severity, c.count) for c in counts)["medium"] == 0


def test_source_counts_match_and_are_descending(metrics, store):
    sources = metrics.count_by_source()
    as_map = {c.source: c.count for c in sources}
    assert as_map["wazuh"] == store.count(AlertQuery(source="wazuh"))
    assert as_map["journalctl"] == 5
    counts = [c.count for c in sources]
    assert counts == sorted(counts, reverse=True)


def test_top_hosts_match_and_are_ranked(metrics):
    hosts = metrics.top_hosts()
    as_map = {h.host: h.count for h in hosts}
    assert as_map["wk-09"] == 7
    assert as_map["dc-01"] == 3
    assert [h.count for h in hosts] == sorted([h.count for h in hosts], reverse=True)


def test_top_hosts_respects_the_limit(metrics):
    assert len(metrics.top_hosts(limit=1)) == 1


def test_overview_reports_the_backend_identity(metrics):
    """The GUI must be able to show which database it is reading (#153)."""
    backend = metrics.overview().backend
    assert backend["dialect"] == "sqlite"
    assert backend["alert_count"] == 15


def test_recent_windows_are_computed(tmp_path):
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'r.db'}")
    now = datetime.now(timezone.utc)
    store.save_all([
        make_alert(1, ts=now - timedelta(hours=2)),
        make_alert(2, ts=now - timedelta(days=3)),
        make_alert(3, ts=now - timedelta(days=30)),
    ])
    overview = DashboardMetrics(store).overview()
    assert overview.last_24h == 1
    assert overview.last_7d == 2
    assert overview.total_alerts == 3


# ── Time series ─────────────────────────────────────────────────────────────


def test_alerts_over_time_buckets_cover_the_window(tmp_path):
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 't.db'}")
    base = datetime.now(timezone.utc) - timedelta(hours=6)
    store.save_all([make_alert(i, ts=base + timedelta(hours=i)) for i in range(6)])

    points = DashboardMetrics(store).alerts_over_time(
        since=base - timedelta(minutes=1),
        until=datetime.now(timezone.utc),
        buckets=6,
    )
    assert len(points) == 6
    assert sum(p.count for p in points) == 6


def test_alerts_over_time_is_empty_for_an_inverted_window(metrics):
    now = datetime.now(timezone.utc)
    assert metrics.alerts_over_time(since=now, until=now - timedelta(hours=1)) == []


def test_alerts_over_time_bucketing_is_dialect_independent(tmp_path):
    """Bucketed in Python so the series renders on SQLite and Postgres alike."""
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'd.db'}")
    base = datetime.now(timezone.utc) - timedelta(hours=4)
    store.save_all([make_alert(i, ts=base + timedelta(minutes=i * 30)) for i in range(8)])
    points = DashboardMetrics(store).alerts_over_time(
        since=base, until=datetime.now(timezone.utc), buckets=4,
    )
    assert sum(p.count for p in points) == 8


# ── Scale ───────────────────────────────────────────────────────────────────


def test_aggregation_holds_on_a_large_store(tmp_path):
    """The thousand-row store that motivated #153, counted in SQL not Python."""
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'big.db'}")
    store.save_all([
        make_alert(i, severity=Severity.CRITICAL if i % 10 == 0 else Severity.LOW)
        for i in range(1030)
    ])
    metrics = DashboardMetrics(store)
    overview = metrics.overview()
    assert overview.total_alerts == 1030
    by_sev = {c.severity: c.count for c in overview.by_severity}
    assert by_sev["critical"] == 103
    assert by_sev["low"] == 927


# ── Endpoints ───────────────────────────────────────────────────────────────


def test_overview_endpoint(client):
    body = client.get("/dashboard/overview").json()
    assert body["total_alerts"] == 15
    assert any(s["severity"] == "critical" and s["count"] == 3 for s in body["by_severity"])
    assert body["backend"]["dialect"] == "sqlite"


def test_severity_endpoint(client):
    body = client.get("/dashboard/severity").json()
    assert {s["severity"] for s in body} >= {"critical", "high", "low"}


def test_sources_endpoint(client):
    body = client.get("/dashboard/sources").json()
    assert {s["source"] for s in body} == {"wazuh", "journalctl"}


def test_top_hosts_endpoint(client):
    body = client.get("/dashboard/top-hosts?limit=2").json()
    assert len(body) == 2


def test_alerts_over_time_endpoint(client):
    body = client.get("/dashboard/alerts-over-time?hours=24&buckets=12").json()
    assert body["interval"] == "24.0h"
    assert len(body["points"]) == 12


def test_alerts_endpoint_pages_and_reports_the_total(client):
    body = client.get("/dashboard/alerts?limit=5").json()
    assert len(body["rows"]) == 5
    assert body["total"] == 15, "the total is the table, not the page"


def test_alerts_endpoint_filters_by_severity(client):
    body = client.get("/dashboard/alerts?severity=critical&limit=50").json()
    assert body["total"] == 3
    assert all(r["severity"] == "critical" for r in body["rows"])


def test_alerts_endpoint_marks_demo_rows(tmp_path, monkeypatch):
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'demo.db'}")
    store.save_all([make_alert(1), make_alert(2, demo=True)])
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_store] = lambda: store
    rows = TestClient(app).get("/dashboard/alerts?limit=10").json()["rows"]
    demo_rows = [r for r in rows if r["is_demo"]]
    assert len(demo_rows) == 1
    assert demo_rows[0]["source"].startswith("demo:")


def test_a_database_failure_is_a_503_not_a_500(tmp_path):
    from sqlalchemy import text

    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'broken.db'}")
    with store.engine.begin() as conn:
        conn.execute(text("DROP TABLE alerts"))
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_store] = lambda: store
    response = TestClient(app).get("/dashboard/overview")
    assert response.status_code == 503


def test_the_router_is_mounted_on_the_service():
    pytest.importorskip("torch")
    pytest.importorskip("tensorflow")
    from src.api.inference_service import app as service

    paths = service.openapi()["paths"]
    assert "/dashboard/overview" in paths
    assert "/dashboard/alerts-over-time" in paths


# ── ATT&CK coverage ─────────────────────────────────────────────────────────


@pytest.fixture
def attack_store(tmp_path) -> AlertStore:
    """A store whose mappings are deliberately multi-valued and partly absent.

    The single-tactic case would pass with a plain GROUP BY, so it cannot be
    the only case covered: one alert carries two tactics and two techniques,
    and three carry none at all.
    """
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'attack.db'}")
    alerts = []
    for i in range(4):
        a = make_alert(i, severity=Severity.HIGH)
        a.mitre_tactics = ["Credential Access"]
        a.mitre_techniques = ["T1110"]
        alerts.append(a)
    both = make_alert(50, severity=Severity.CRITICAL)
    both.mitre_tactics = ["Credential Access", "Exfiltration"]
    both.mitre_techniques = ["T1110", "T1041"]
    alerts.append(both)
    alerts.extend(make_alert(100 + i) for i in range(3))  # unmapped
    store.save_all(alerts)
    return store


def test_attack_coverage_counts_each_tactic_in_a_multi_valued_mapping(attack_store):
    coverage = DashboardMetrics(attack_store).attack_coverage()
    tactics = {t.name: t.count for t in coverage.tactics}
    # The two-tactic alert counts once for each, so Credential Access is the
    # four single-tactic alerts plus it.
    assert tactics == {"Credential Access": 5, "Exfiltration": 1}
    techniques = {t.name: t.count for t in coverage.techniques}
    assert techniques == {"T1110": 5, "T1041": 1}


def test_attack_coverage_reports_mapped_against_the_whole_store(attack_store):
    coverage = DashboardMetrics(attack_store).attack_coverage()
    # Unmapped alerts are not a tactic with zero hits; they are outside the
    # numerator and inside the denominator.
    assert coverage.mapped == 5
    assert coverage.total_alerts == attack_store.count() == 8


def test_attack_coverage_is_ranked_and_limited(attack_store):
    coverage = DashboardMetrics(attack_store).attack_coverage(limit=1)
    assert [t.name for t in coverage.tactics] == ["Credential Access"]
    assert len(coverage.techniques) == 1


def test_attack_coverage_is_empty_without_mappings(store):
    coverage = DashboardMetrics(store).attack_coverage()
    assert coverage.tactics == [] and coverage.techniques == []
    assert coverage.mapped == 0
    assert coverage.total_alerts == store.count() == 15


def test_mitre_endpoint_serves_the_same_numbers(client, store):
    body = client.get("/dashboard/mitre").json()
    coverage = DashboardMetrics(store).attack_coverage()
    assert body["mapped"] == coverage.mapped
    assert body["total_alerts"] == coverage.total_alerts == 15


def test_mitre_endpoint_honours_the_severity_filter(attack_store, monkeypatch):
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_store] = lambda: attack_store
    body = TestClient(app).get("/dashboard/mitre?severity=critical").json()
    # Only the critical alert, which is the one carrying both tactics.
    assert {t["name"] for t in body["tactics"]} == {"Credential Access", "Exfiltration"}
    assert body["mapped"] == 1


def test_attack_coverage_merges_tactic_ids_with_tactic_names(tmp_path):
    """Producers disagree on tactic format; the panel must not show both.

    Wazuh group mapping writes "Credential Access", the detector mapping writes
    "TA0006". Ranked side by side they are two rows for one tactic, and the ID
    row is unreadable to an analyst.
    """
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'mixed.db'}")
    by_name = make_alert(1)
    by_name.mitre_tactics = ["Credential Access"]
    by_id = make_alert(2)
    by_id.mitre_tactics = ["TA0006"]
    lowercased = make_alert(3)
    lowercased.mitre_tactics = ["ta0006"]
    store.save_all([by_name, by_id, lowercased])

    coverage = DashboardMetrics(store).attack_coverage()
    assert [(t.name, t.count) for t in coverage.tactics] == [("Credential Access", 3)]


def test_attack_coverage_keeps_tactics_it_cannot_resolve(tmp_path):
    # An unknown value is still a real mapping someone made; dropping it would
    # silently shrink the picture.
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'unknown.db'}")
    odd = make_alert(1)
    odd.mitre_tactics = ["TA9999"]
    store.save_all([odd])
    coverage = DashboardMetrics(store).attack_coverage()
    assert [t.name for t in coverage.tactics] == ["TA9999"]
