import os

import pytest

from src.config.settings import Settings


def test_settings_load_from_env(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")

    settings = Settings()  # type: ignore[call-arg]

    assert settings.wazuh_api_url == "https://wazuh.example.com:55000"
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
    monkeypatch.delenv("LLM_PRIMARY_MODEL", raising=False)
    monkeypatch.delenv("LLM_VALIDATOR_MODEL", raising=False)
    monkeypatch.delenv("ANTARES_MAX_TERMINAL_CALLS", raising=False)
    monkeypatch.delenv("WAZUH_VERIFY_TLS", raising=False)

    settings = Settings(_env_file=None)  # type: ignore[call-arg]

    assert settings.ollama_host == "http://localhost:11434"
    assert settings.agent_port == 8765
    assert settings.wazuh_verify_tls is True
    assert settings.llm_primary_model == "phi4-mini"
    assert settings.llm_validator_model == "cisco-antares-350m"
    assert settings.antares_max_terminal_calls == 15


def test_wazuh_tls_verification_can_be_disabled_explicitly(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")
    monkeypatch.setenv("WAZUH_VERIFY_TLS", "false")

    settings = Settings(_env_file=None)  # type: ignore[call-arg]

    assert settings.wazuh_verify_tls is False


def test_llm_model_selection_from_env(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")
    monkeypatch.setenv("LLM_PRIMARY_MODEL", "phi4-mini:3.8b")
    monkeypatch.setenv("LLM_VALIDATOR_MODEL", "cisco-antares-350m:latest")
    monkeypatch.setenv("ANTARES_MAX_TERMINAL_CALLS", "10")

    settings = Settings()  # type: ignore[call-arg]

    assert settings.llm_primary_model == "phi4-mini:3.8b"
    assert settings.llm_validator_model == "cisco-antares-350m:latest"
    assert settings.antares_max_terminal_calls == 10


def test_secondary_validator_defaults(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")
    monkeypatch.delenv("LLM_SECONDARY_VALIDATOR_MODEL", raising=False)
    monkeypatch.delenv("LLM_SECONDARY_VALIDATION_ENABLED", raising=False)
    monkeypatch.delenv("LLM_SECONDARY_VALIDATION_TIMEOUT", raising=False)

    settings = Settings(_env_file=None)  # type: ignore[call-arg]

    assert settings.llm_secondary_validator_model == "llama3.3"
    assert settings.llm_secondary_validation_enabled is True
    assert settings.llm_secondary_validation_timeout == 180.0


def test_secondary_validator_from_env(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh.example.com:55000")
    monkeypatch.setenv("WAZUH_API_USER", "admin")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://u:p@localhost/db")
    monkeypatch.setenv("LLM_SECONDARY_VALIDATOR_MODEL", "llama3.2")
    monkeypatch.setenv("LLM_SECONDARY_VALIDATION_ENABLED", "false")
    monkeypatch.setenv("LLM_SECONDARY_VALIDATION_TIMEOUT", "30")

    settings = Settings()  # type: ignore[call-arg]

    assert settings.llm_secondary_validator_model == "llama3.2"
    assert settings.llm_secondary_validation_enabled is False
    assert settings.llm_secondary_validation_timeout == 30.0
