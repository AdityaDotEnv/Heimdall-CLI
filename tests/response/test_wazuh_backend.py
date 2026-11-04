"""The Wazuh active-response backend (issue #121, TG#6).

This backend can take a host off the network, and it does so through a fire
and forget API that reports nothing back about what the agent did. So the tests
care about two things above correctness of the happy path: that it refuses
rather than guessing which agent should act, and that local containment state
and the remote command never disagree about what happened.
"""

from __future__ import annotations

import pytest

from src.models.response_action import ActionType
from src.response.backend import (
    DEFAULT_ACTIVE_RESPONSE_COMMANDS,
    BackendError,
    ContainmentStateStore,
    ResponseBackend,
    SimulatedBackend,
    WazuhActiveResponseBackend,
)


class FakeWazuhClient:
    """Records active-response calls instead of making them."""

    def __init__(self, *, agents: dict[str, str] | None = None, fail: bool = False) -> None:
        self.agents = agents or {"web-01": "003"}
        self.fail = fail
        self.calls: list[dict] = []

    def resolve_agent_id(self, hostname: str):
        return self.agents.get(hostname)

    def send_active_response(self, *, agent_id, command, arguments=None, alert=None):
        if self.fail:
            raise RuntimeError("manager unreachable")
        self.calls.append(
            {"agent_id": agent_id, "command": command, "arguments": arguments, "alert": alert}
        )
        return {"data": {"affected_items": [agent_id], "total_affected_items": 1}}


@pytest.fixture
def backend(tmp_path):
    return WazuhActiveResponseBackend(
        FakeWazuhClient(),
        dsn=f"sqlite:///{tmp_path / 'state.db'}",
        enforcement_agent_id="001",
        identity_agent_id="002",
    )


# ── Interface conformance ───────────────────────────────────────────────────


def test_it_is_a_response_backend(backend):
    """The whole point of #121 is that this is a drop-in, not a special case."""
    assert isinstance(backend, ResponseBackend)
    assert backend.name == "wazuh-active-response"


def test_simulated_backend_still_behaves_the_same(tmp_path):
    """The state store was extracted out of it; nothing observable changed."""
    simulated = SimulatedBackend(dsn=f"sqlite:///{tmp_path / 'sim.db'}")
    assert simulated.apply(ActionType.BLOCK_IP, "198.51.100.7") is True
    assert simulated.apply(ActionType.BLOCK_IP, "198.51.100.7") is False
    assert simulated.is_contained(ActionType.BLOCK_IP, "198.51.100.7")
    assert simulated.revert(ActionType.BLOCK_IP, "198.51.100.7") is True
    assert simulated.active() == []


# ── Agent routing ───────────────────────────────────────────────────────────


def test_isolate_host_resolves_the_agent_from_the_hostname(backend):
    assert backend.apply(ActionType.ISOLATE_HOST, "web-01") is True
    call = backend.client.calls[-1]
    assert call["agent_id"] == "003"
    assert call["command"] == DEFAULT_ACTIVE_RESPONSE_COMMANDS[ActionType.ISOLATE_HOST]


def test_unknown_hostname_is_refused_not_guessed(backend):
    with pytest.raises(BackendError, match="no Wazuh agent is registered"):
        backend.apply(ActionType.ISOLATE_HOST, "not-a-host")
    assert backend.client.calls == []


def test_block_ip_goes_to_the_enforcement_agent(backend):
    assert backend.apply(ActionType.BLOCK_IP, "198.51.100.7") is True
    assert backend.client.calls[-1]["agent_id"] == "001"


def test_block_ip_is_refused_without_an_enforcement_agent(tmp_path):
    """A firewall command must not land on an arbitrary workstation."""
    backend = WazuhActiveResponseBackend(
        FakeWazuhClient(), dsn=f"sqlite:///{tmp_path / 's.db'}"
    )
    with pytest.raises(BackendError, match="enforcement_agent_id"):
        backend.apply(ActionType.BLOCK_IP, "198.51.100.7")
    assert backend.client.calls == []


def test_disable_account_goes_to_the_identity_agent(backend):
    assert backend.apply(ActionType.DISABLE_ACCOUNT, "alice") is True
    assert backend.client.calls[-1]["agent_id"] == "002"


def test_disable_account_is_refused_without_an_identity_agent(tmp_path):
    backend = WazuhActiveResponseBackend(
        FakeWazuhClient(), dsn=f"sqlite:///{tmp_path / 's.db'}", enforcement_agent_id="001"
    )
    with pytest.raises(BackendError, match="identity_agent_id"):
        backend.apply(ActionType.DISABLE_ACCOUNT, "alice")


def test_an_action_with_no_configured_command_is_refused(tmp_path):
    backend = WazuhActiveResponseBackend(
        FakeWazuhClient(),
        dsn=f"sqlite:///{tmp_path / 's.db'}",
        enforcement_agent_id="001",
        commands={},
    )
    with pytest.raises(BackendError, match="no Wazuh active-response command is configured"):
        backend.apply(ActionType.BLOCK_IP, "198.51.100.7")


# ── State and the remote command must agree ─────────────────────────────────


def test_a_failed_send_records_no_containment(backend):
    """Otherwise the next call reports a containment that never happened."""
    backend.client.fail = True
    with pytest.raises(RuntimeError, match="manager unreachable"):
        backend.apply(ActionType.BLOCK_IP, "198.51.100.7")
    assert backend.is_contained(ActionType.BLOCK_IP, "198.51.100.7") is False
    assert backend.active() == []


def test_repeat_apply_does_not_re_send(backend):
    assert backend.apply(ActionType.BLOCK_IP, "198.51.100.7") is True
    assert backend.apply(ActionType.BLOCK_IP, "198.51.100.7") is False
    assert len(backend.client.calls) == 1


def test_revert_sends_the_rollback_command(backend):
    backend.apply(ActionType.ISOLATE_HOST, "web-01")
    assert backend.revert(ActionType.ISOLATE_HOST, "web-01") is True
    assert backend.client.calls[-1]["command"] == "!heimdall-restore0"
    assert backend.is_contained(ActionType.ISOLATE_HOST, "web-01") is False


def test_revert_of_nothing_is_a_noop(backend):
    assert backend.revert(ActionType.BLOCK_IP, "198.51.100.7") is False
    assert backend.client.calls == []


def test_a_failed_rollback_leaves_the_containment_on_the_books(backend):
    """As far as anyone knows the host is still isolated, so say so."""
    backend.apply(ActionType.ISOLATE_HOST, "web-01")
    backend.client.fail = True
    with pytest.raises(RuntimeError):
        backend.revert(ActionType.ISOLATE_HOST, "web-01")
    assert backend.is_contained(ActionType.ISOLATE_HOST, "web-01") is True


def test_rollback_without_a_configured_command_is_refused(tmp_path):
    backend = WazuhActiveResponseBackend(
        FakeWazuhClient(),
        dsn=f"sqlite:///{tmp_path / 's.db'}",
        enforcement_agent_id="001",
        rollback_commands={},
    )
    backend.apply(ActionType.BLOCK_IP, "198.51.100.7")
    with pytest.raises(BackendError, match="roll back"):
        backend.revert(ActionType.BLOCK_IP, "198.51.100.7")
    assert backend.is_contained(ActionType.BLOCK_IP, "198.51.100.7") is True


# ── What gets sent ──────────────────────────────────────────────────────────


def test_the_alert_block_carries_the_target_and_the_reason(backend):
    """Wazuh's bundled scripts read srcip out of the alert block."""
    backend.apply(ActionType.BLOCK_IP, "198.51.100.7", investigation_id="INV-1")
    alert = backend.client.calls[-1]["alert"]
    assert alert["data"]["srcip"] == "198.51.100.7"
    assert "block_ip" in alert["rule"]["description"]
    assert alert["investigation_id"] == "INV-1"


def test_the_manager_response_is_kept_for_review(backend):
    """A 200 means the manager queued it, not that the host is contained."""
    backend.apply(ActionType.ISOLATE_HOST, "web-01", investigation_id="INV-2")
    store = ContainmentStateStore(str(backend.state.engine.url))
    row = store.active()[0]
    assert row["investigation_id"] == "INV-2"


def test_containment_survives_a_new_backend_instance(tmp_path):
    """Idempotency has to hold across process restarts, not just in memory."""
    dsn = f"sqlite:///{tmp_path / 'shared.db'}"
    first = WazuhActiveResponseBackend(
        FakeWazuhClient(), dsn=dsn, enforcement_agent_id="001"
    )
    first.apply(ActionType.BLOCK_IP, "198.51.100.7")

    second = WazuhActiveResponseBackend(
        FakeWazuhClient(), dsn=dsn, enforcement_agent_id="001"
    )
    assert second.apply(ActionType.BLOCK_IP, "198.51.100.7") is False
    assert second.client.calls == []
