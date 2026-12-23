from types import SimpleNamespace

import pytest

from src.response.actions import ResponseExecutor
from src.response.backend import SimulatedBackend
from src.response import factory


def _settings(**overrides):
    values = {
        "wazuh_active_response_enabled": False,
        "wazuh_api_url": "https://wazuh.example.test:55000",
        "wazuh_api_user": "heimdall",
        "wazuh_api_password": "secret",
        "wazuh_verify_tls": True,
        "wazuh_active_response_timeout": 7.5,
        "wazuh_enforcement_agent_id": "001",
        "wazuh_identity_agent_id": "002",
        "protected_hosts": "",
        "protected_accounts": "",
        "protected_networks": "",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_response_backend_is_simulated_by_default():
    executor = factory.build_response_executor(_settings())

    assert isinstance(executor, ResponseExecutor)
    assert isinstance(executor.backend, SimulatedBackend)


def test_enabled_wazuh_backend_uses_settings(monkeypatch):
    captured = {}

    class FakeClient:
        def __init__(self, **kwargs):
            captured["client"] = kwargs

    class FakeBackend:
        def __init__(self, client, **kwargs):
            captured["backend_client"] = client
            captured["backend"] = kwargs

    monkeypatch.setattr(factory, "WazuhClient", FakeClient)
    monkeypatch.setattr(factory, "WazuhActiveResponseBackend", FakeBackend)

    executor = factory.build_response_executor(
        _settings(wazuh_active_response_enabled=True)
    )

    assert isinstance(executor.backend, FakeBackend)
    assert captured["client"] == {
        "base_url": "https://wazuh.example.test:55000",
        "username": "heimdall",
        "password": "secret",
        "verify_tls": True,
        "timeout": 7.5,
    }
    assert captured["backend"] == {
        "enforcement_agent_id": "001",
        "identity_agent_id": "002",
    }


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"wazuh_api_url": "not-a-url"}, "valid WAZUH_API_URL"),
        ({"wazuh_api_user": ""}, "WAZUH_API_USER"),
        ({"wazuh_api_password": ""}, "WAZUH_API_PASSWORD"),
    ],
)
def test_enabled_wazuh_backend_fails_closed_on_invalid_settings(overrides, message):
    with pytest.raises(ValueError, match=message):
        factory.build_response_executor(
            _settings(wazuh_active_response_enabled=True, **overrides)
        )
