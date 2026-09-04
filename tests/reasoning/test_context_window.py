from datetime import datetime, timedelta, timezone

from src.models import Alert, Severity
from src.reasoning.context_window import ContextWindow, estimate_tokens
from src.wazuh.storage import AlertStore

BASE_TS = datetime(2026, 6, 30, 12, 0, 0, tzinfo=timezone.utc)


def make_alert(alert_id: str, minutes: int, **overrides) -> Alert:
    defaults = dict(
        id=alert_id,
        ts=BASE_TS + timedelta(minutes=minutes),
        severity=Severity.MEDIUM,
        rule_description="sshd: failed password",
        raw_log="test log line",
    )
    defaults.update(overrides)
    return Alert(**defaults)


def make_store(tmp_path, alerts: list[Alert]) -> AlertStore:
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'test.db'}")
    store.save_all(alerts)
    return store


def test_fetch_related_matches_by_source_ip(tmp_path):
    target = make_alert("a-10", 10, source_ip="10.0.0.5")
    related = make_alert("a-5", 5, source_ip="10.0.0.5")
    unrelated = make_alert("a-6", 6, source_ip="10.0.0.99")
    store = make_store(tmp_path, [target, related, unrelated])

    window = ContextWindow(store)
    results = window.fetch_related(target)

    ids = {r.alert.id for r in results}
    assert ids == {"a-5"}
    assert results[0].matched_on == ["source_ip"]


def test_fetch_related_matches_by_user(tmp_path):
    target = make_alert("a-10", 10, user="jdoe")
    related = make_alert("a-5", 5, user="jdoe")
    unrelated = make_alert("a-6", 6, user="someone-else")
    store = make_store(tmp_path, [target, related, unrelated])

    window = ContextWindow(store)
    results = window.fetch_related(target)

    ids = {r.alert.id for r in results}
    assert ids == {"a-5"}
    assert results[0].matched_on == ["user"]


def test_fetch_related_matches_by_host(tmp_path):
    target = make_alert("a-10", 10, agent_id="042")
    related = make_alert("a-5", 5, agent_id="042")
    unrelated = make_alert("a-6", 6, agent_id="099")
    store = make_store(tmp_path, [target, related, unrelated])

    window = ContextWindow(store)
    results = window.fetch_related(target)

    ids = {r.alert.id for r in results}
    assert ids == {"a-5"}
    assert results[0].matched_on == ["host"]


def test_fetch_related_excludes_the_alert_itself(tmp_path):
    target = make_alert("a-10", 10, source_ip="10.0.0.5")
    store = make_store(tmp_path, [target])

    window = ContextWindow(store)
    results = window.fetch_related(target)

    assert results == []


def test_fetch_related_excludes_alerts_after_the_target(tmp_path):
    target = make_alert("a-10", 10, source_ip="10.0.0.5")
    before = make_alert("a-5", 5, source_ip="10.0.0.5")
    after = make_alert("a-15", 15, source_ip="10.0.0.5")
    store = make_store(tmp_path, [target, before, after])

    window = ContextWindow(store)
    results = window.fetch_related(target)

    ids = {r.alert.id for r in results}
    assert ids == {"a-5"}


def test_fetch_related_respects_window_size_of_ten(tmp_path):
    target = make_alert("target", 100, source_ip="10.0.0.5")
    related = [make_alert(f"a-{i}", i, source_ip="10.0.0.5") for i in range(15)]
    store = make_store(tmp_path, [target, *related])

    window = ContextWindow(store, window_size=10)
    results = window.fetch_related(target)

    assert len(results) == 10
    # newest-first: should be the 10 most recent (a-14 down to a-5)
    assert {r.alert.id for r in results} == {f"a-{i}" for i in range(5, 15)}


def test_build_summarises_related_alerts_chronologically(tmp_path):
    target = make_alert("target", 100, source_ip="10.0.0.5")
    related = [make_alert(f"a-{i}", i, source_ip="10.0.0.5") for i in range(3)]
    store = make_store(tmp_path, [target, *related])

    window = ContextWindow(store)
    context = window.build(target)

    assert [ra.alert.id for ra in context.related_alerts] == ["a-0", "a-1", "a-2"]
    assert context.summary_text.index("a-0") < context.summary_text.index("a-2")
    assert context.truncated is False


def test_build_stays_within_token_budget(tmp_path):
    long_description = "x" * 500  # forces each line well over budget/window_size tokens
    target = make_alert("target", 100, source_ip="10.0.0.5")
    related = [
        make_alert(f"a-{i}", i, source_ip="10.0.0.5", rule_description=long_description)
        for i in range(10)
    ]
    store = make_store(tmp_path, [target, *related])

    window = ContextWindow(store, window_size=10, token_budget=200)
    context = window.build(target)

    assert context.token_estimate <= 200
    assert context.truncated is True
    assert len(context.related_alerts) < 10
    # the most recent alerts (closest to the target) are the ones kept
    kept_ids = {ra.alert.id for ra in context.related_alerts}
    assert "a-9" in kept_ids


def test_estimate_tokens_is_roughly_chars_over_four():
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("a" * 40) == 10
