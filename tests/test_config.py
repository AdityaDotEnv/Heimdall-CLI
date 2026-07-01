import os

import pytest

from src.config.settings import Settings


def test_settings_load_from_env(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")
    monkeypatch.setenv("OLLAMA_MODEL", "mistral:7b")

    settings = Settings()  # type: ignore[call-arg]

    assert settings.wazuh_api_url == "https://wazuh.example.com:55000"
    assert settings.ollama_model == "mistral:7b"
    assert settings.postgres_dsn == "postgresql://u:p@localhost/db"


def test_settings_requires_mandatory_fields(monkeypatch):
    monkeypatch.delenv("WAZUH_API_URL", raising=False)
    monkeypatch.delenv("WAZUH_API_USER", raising=False)
    monkeypatch.delenv("WAZUH_API_PASSWORD", raising=False)
    monkeypatch.delenv("POSTGRES_DSN", raising=False)
    monkeypatch.setattr("pydantic_settings.sources.DotEnvSettingsSource.__call__", lambda self: {})

    with pytest.raises(Exception):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_settings_defaults_applied(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.delenv("AGENT_PORT", raising=False)

    settings = Settings()  # type: ignore[call-arg]

    assert settings.ollama_host == "http://localhost:11434"
    assert settings.agent_port == 8765
    assert settings.wazuh_verify_tls is False
