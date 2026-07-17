from datetime import datetime, timezone

import pytest
import responses

from src.models import Severity
from src.wazuh.client import WazuhClient, WazuhAuthError, _severity_from_level


BASE_URL = "https://wazuh.test:55000"


def _sample_raw_alert(i: int, level: int = 7) -> dict:
    return {
        "id": f"alert-{i:03d}",
        "timestamp": f"2026-06-30T12:{i:02d}:00.000+0000",
        "rule": {
            "id": "5710",
            "level": level,
            "description": "sshd: brute force attempt",
            "mitre": {"tactic": ["Initial Access"], "id": ["T1110"]},
        },
        "agent": {"id": "001", "name": "web-01"},
        "data": {"srcip": f"10.0.0.{i}", "dstip": "10.0.0.1"},
        "decoder": {"name": "sshd"},
        "location": "/var/log/auth.log",
        "full_log": f"Jun 30 12:{i:02d}:00 sshd[123]: Failed password attempt {i}",
    }


def _mock_auth():
    responses.add(
        responses.POST,
        f"{BASE_URL}/security/user/authenticate",
        json={"data": {"token": "fake-token"}},
        status=200,
    )


@responses.activate
def test_get_alerts_returns_ten_sample_alerts_and_dedupes():
    _mock_auth()

    sample_alerts = [_sample_raw_alert(i) for i in range(10)]
    # First (and only, since count < limit) page.
    responses.add(
        responses.GET,
        f"{BASE_URL}/alerts",
        json={"data": {"affected_items": sample_alerts}},
        status=200,
    )

    client = WazuhClient(BASE_URL, "user", "pass", verify_tls=False)
    alerts = client.get_alerts(since=datetime(2026, 6, 30, tzinfo=timezone.utc), limit=500)

    assert len(alerts) == 10
    ids = {a.id for a in alerts}
    assert ids == {f"alert-{i:03d}" for i in range(10)}
    assert all(a.rule_id == "5710" for a in alerts)
    assert all(a.mitre_techniques == ["T1110"] for a in alerts)


@responses.activate
def test_get_alerts_deduplicates_across_pages():
    _mock_auth()

    page1 = [_sample_raw_alert(i) for i in range(5)]
    # Overlapping alert (id 4 repeated) plus new ones — simulate SIEM overlap on page boundary.
    page2 = [_sample_raw_alert(4)] + [_sample_raw_alert(i) for i in range(5, 9)]

    responses.add(responses.GET, f"{BASE_URL}/alerts", json={"data": {"affected_items": page1}}, status=200)
    responses.add(responses.GET, f"{BASE_URL}/alerts", json={"data": {"affected_items": page2}}, status=200)

    client = WazuhClient(BASE_URL, "user", "pass", verify_tls=False)
    alerts = client.get_alerts(limit=5)

    ids = [a.id for a in alerts]
    assert len(ids) == len(set(ids)), "duplicate alert IDs were not deduplicated"
    assert len(alerts) == 9  # 0-8 inclusive, with id 4 deduped


@responses.activate
def test_get_alerts_paginates_until_short_page():
    _mock_auth()

    full_page = [_sample_raw_alert(i) for i in range(3)]
    short_page = [_sample_raw_alert(i) for i in range(3, 5)]

    responses.add(responses.GET, f"{BASE_URL}/alerts", json={"data": {"affected_items": full_page}}, status=200)
    responses.add(responses.GET, f"{BASE_URL}/alerts", json={"data": {"affected_items": short_page}}, status=200)

    client = WazuhClient(BASE_URL, "user", "pass", verify_tls=False)
    alerts = client.get_alerts(limit=3)

    assert len(alerts) == 5
    assert len(responses.calls) == 3  # 1 auth + 2 page fetches


@responses.activate
def test_authentication_failure_raises():
    responses.add(
        responses.POST,
        f"{BASE_URL}/security/user/authenticate",
        json={"error": "invalid credentials"},
        status=401,
    )

    client = WazuhClient(BASE_URL, "user", "wrong-pass", verify_tls=False)
    with pytest.raises(WazuhAuthError):
        client.get_alerts()


@responses.activate
def test_expired_token_triggers_reauth():
    responses.add(
        responses.POST,
        f"{BASE_URL}/security/user/authenticate",
        json={"data": {"token": "token-1"}},
        status=200,
    )
    # First call: token expired.
    responses.add(responses.GET, f"{BASE_URL}/alerts", json={"detail": "expired"}, status=401)
    # Re-authenticate.
    responses.add(
        responses.POST,
        f"{BASE_URL}/security/user/authenticate",
        json={"data": {"token": "token-2"}},
        status=200,
    )
    # Retry succeeds.
    responses.add(
        responses.GET,
        f"{BASE_URL}/alerts",
        json={"data": {"affected_items": [_sample_raw_alert(0)]}},
        status=200,
    )

    client = WazuhClient(BASE_URL, "user", "pass", verify_tls=False)
    alerts = client.get_alerts()
    assert len(alerts) == 1


@pytest.mark.parametrize(
    "level,expected",
    [
        (0, Severity.INFO),
        (2, Severity.INFO),
        (3, Severity.LOW),
        (5, Severity.LOW),
        (6, Severity.MEDIUM),
        (8, Severity.MEDIUM),
        (9, Severity.HIGH),
        (11, Severity.HIGH),
        (12, Severity.CRITICAL),
        (15, Severity.CRITICAL),
        (None, Severity.INFO),
    ],
)
def test_severity_mapping(level, expected):
    assert _severity_from_level(level) == expected
