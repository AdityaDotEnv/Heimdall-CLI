"""Wazuh manager calls added for active response (issue #121, TG#6).

``send_active_response`` is the one call in this codebase that asks another
system to change a host's network state, so the tests cover the request it
actually builds, the token refresh that would otherwise surface as a spurious
failure, and the agent lookup refusing to guess.
"""

from __future__ import annotations

import pytest

from src.wazuh.client import WazuhAuthError, WazuhClient


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = "fake"

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeSession:
    """Scripts manager responses and records what was sent."""

    def __init__(self, *, auth_token="tok-1", responses=None):
        self.auth_token = auth_token
        self.responses = list(responses or [])
        self.requests: list[dict] = []
        self.auth_calls = 0

    def post(self, url, auth=None, verify=None, timeout=None):
        self.auth_calls += 1
        return FakeResponse(200, {"data": {"token": f"{self.auth_token}-{self.auth_calls}"}})

    def request(self, method, url, headers=None, params=None, json=None, verify=None, timeout=None):
        self.requests.append(
            {"method": method, "url": url, "headers": headers, "params": params, "json": json}
        )
        return self.responses.pop(0) if self.responses else FakeResponse(200, {"data": {}})


def make_client(session) -> WazuhClient:
    return WazuhClient(
        base_url="https://wazuh.test:55000/",
        username="u",
        password="p",
        session=session,
    )


# ── Agent resolution ────────────────────────────────────────────────────────


def test_resolve_agent_id_finds_the_registered_agent():
    session = FakeSession(responses=[
        FakeResponse(200, {"data": {"affected_items": [{"id": "003", "name": "web-01"}]}})
    ])
    assert make_client(session).resolve_agent_id("web-01") == "003"
    assert session.requests[-1]["params"] == {"name": "web-01"}


def test_resolve_agent_id_is_case_insensitive():
    session = FakeSession(responses=[
        FakeResponse(200, {"data": {"affected_items": [{"id": "003", "name": "WEB-01"}]}})
    ])
    assert make_client(session).resolve_agent_id("web-01") == "003"


def test_resolve_agent_id_returns_none_for_an_unknown_host():
    """A near miss must not become a firewall command on the wrong agent."""
    session = FakeSession(responses=[FakeResponse(200, {"data": {"affected_items": []}})])
    assert make_client(session).resolve_agent_id("nope") is None


def test_resolve_agent_id_ignores_a_partial_name_match():
    session = FakeSession(responses=[
        FakeResponse(200, {"data": {"affected_items": [{"id": "009", "name": "web-010"}]}})
    ])
    assert make_client(session).resolve_agent_id("web-01") is None


def test_resolve_agent_id_tolerates_a_missing_data_block():
    session = FakeSession(responses=[FakeResponse(200, {})])
    assert make_client(session).resolve_agent_id("web-01") is None


# ── Active response ─────────────────────────────────────────────────────────


def test_active_response_targets_one_agent_with_a_put():
    session = FakeSession(responses=[
        FakeResponse(200, {"data": {"affected_items": ["003"], "total_affected_items": 1}})
    ])
    result = make_client(session).send_active_response(
        agent_id="003", command="!firewall-drop0", arguments=["198.51.100.7"]
    )
    sent = session.requests[-1]
    assert sent["method"] == "PUT"
    assert sent["url"].endswith("/active-response")
    assert sent["params"] == {"agents_list": "003"}
    assert sent["json"]["command"] == "!firewall-drop0"
    assert sent["json"]["arguments"] == ["198.51.100.7"]
    assert result["data"]["total_affected_items"] == 1


def test_active_response_omits_the_alert_block_when_not_given():
    session = FakeSession()
    make_client(session).send_active_response(agent_id="003", command="!firewall-drop0")
    assert "alert" not in session.requests[-1]["json"]
    assert session.requests[-1]["json"]["arguments"] == []


def test_active_response_passes_the_alert_block_through():
    session = FakeSession()
    make_client(session).send_active_response(
        agent_id="003", command="!firewall-drop0", alert={"data": {"srcip": "198.51.100.7"}}
    )
    assert session.requests[-1]["json"]["alert"]["data"]["srcip"] == "198.51.100.7"


def test_a_manager_error_is_raised_not_swallowed():
    """A refused containment must not look like a successful one."""
    session = FakeSession(responses=[FakeResponse(500)])
    with pytest.raises(RuntimeError, match="HTTP 500"):
        make_client(session).send_active_response(agent_id="003", command="!firewall-drop0")


# ── Token handling ──────────────────────────────────────────────────────────


def test_an_expired_token_is_refreshed_and_the_call_retried():
    session = FakeSession(responses=[FakeResponse(401), FakeResponse(200, {"data": {}})])
    client = make_client(session)
    client.send_active_response(agent_id="003", command="!firewall-drop0")

    assert len(session.requests) == 2, "the call should be retried once"
    assert session.auth_calls == 2, "once lazily, once after the 401"
    assert session.requests[0]["headers"]["Authorization"] != session.requests[1]["headers"]["Authorization"]


def test_a_second_401_is_a_real_failure():
    session = FakeSession(responses=[FakeResponse(401), FakeResponse(401)])
    with pytest.raises(RuntimeError, match="HTTP 401"):
        make_client(session).send_active_response(agent_id="003", command="!firewall-drop0")


def test_a_failed_authentication_surfaces_clearly():
    class NoTokenSession(FakeSession):
        def post(self, url, auth=None, verify=None, timeout=None):
            self.auth_calls += 1
            return FakeResponse(200, {"data": {}})

    with pytest.raises(WazuhAuthError, match="did not contain a token"):
        make_client(NoTokenSession()).resolve_agent_id("web-01")


def test_the_base_url_trailing_slash_does_not_double_up():
    session = FakeSession()
    make_client(session).send_active_response(agent_id="003", command="!x")
    assert "//active-response" not in session.requests[-1]["url"]
