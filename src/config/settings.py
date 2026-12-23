"""Config schema and loader.

Loads settings from `config.yaml` (if present) with environment variables
(from `.env` / the shell) always taking precedence. This mirrors the
Docker/native split: both paths set the same env vars, so config.yaml only
needs to hold values that don't change between environments (or local
overrides during development).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict


def _load_yaml_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {}
    with p.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping at the top level")
    return data


class YamlConfigSource(PydanticBaseSettingsSource):
    """A pydantic-settings source that reads from config.yaml.

    Placed with LOWER priority than env vars / .env, so environment
    variables always win — this keeps the native and Docker paths
    consistent, since both configure everything via env vars.
    """

    def __init__(self, settings_cls: type[BaseSettings], yaml_path: str | Path = "config.yaml"):
        super().__init__(settings_cls)
        self._data = _load_yaml_config(yaml_path)

    def get_field_value(self, field, field_name: str):  # noqa: ANN001
        return self._data.get(field_name), field_name, False

    def __call__(self) -> dict[str, Any]:
        return dict(self._data)


class Settings(BaseSettings):
    """Top-level application settings.

    Precedence (highest to lowest): environment variables > .env file >
    config.yaml > field defaults.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    agent_env: str = Field(default="native", alias="AGENT_ENV")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    wazuh_api_url: str = Field(..., alias="WAZUH_API_URL")
    wazuh_api_user: str = Field(..., alias="WAZUH_API_USER")
    wazuh_api_password: str = Field(..., alias="WAZUH_API_PASSWORD")
    wazuh_verify_tls: bool = Field(default=True, alias="WAZUH_VERIFY_TLS")
    wazuh_initial_lookback_seconds: int = Field(default=3600, alias="WAZUH_INITIAL_LOOKBACK_SECONDS")
    wazuh_alerts_json_path: str = Field(
        default="/var/ossec/logs/alerts/alerts.json", alias="WAZUH_ALERTS_JSON_PATH"
    )

    ollama_host: str = Field(default="http://localhost:11434", alias="OLLAMA_HOST")
    ollama_model: str = Field(default="phi4-mini", alias="OLLAMA_MODEL")
    models_dir: str = Field(default="./models", alias="MODELS_DIR")

    inference_server_url: str = Field(default="http://127.0.0.1:8000", alias="INFERENCE_SERVER_URL")

    # --- Telemetry -> detector feature mapping (issue #134) ---
    # Minimum fraction of a detector schema's features that must be validly
    # mapped before a CNN/LSTM verdict is treated as authoritative. Unset =
    # each schema's registry default (0.9). Required-feature failures block
    # inference regardless of coverage. See docs/input_schemas.md.
    detection_min_feature_coverage: Optional[float] = Field(
        default=None, ge=0.0, le=1.0, alias="DETECTION_MIN_FEATURE_COVERAGE"
    )
    # Run models on 'partial' mappings (missing non-required features imputed
    # with the training mean). Such results are never authoritative.
    detection_allow_partial_inference: bool = Field(
        default=False, alias="DETECTION_ALLOW_PARTIAL_INFERENCE"
    )

    # --- LLM reasoning layer model selection (issue: local LLM client) ---
    # Two roles, not two interchangeable general-purpose models: `primary`
    # does the general reasoning pass (triage, correlation), `validator` is
    # Antares-350M, a small model specialised for vulnerability
    # localization — see src/reasoning/antares_client.py. Both are chosen
    # to run on normal laptop hardware (see DESIGN.md § LLM reasoning layer).
    llm_primary_model: str = Field(default="phi4-mini", alias="LLM_PRIMARY_MODEL")
    llm_validator_model: str = Field(default="cisco-antares-350m", alias="LLM_VALIDATOR_MODEL")

    llm_request_timeout: float = Field(default=60.0, alias="LLM_REQUEST_TIMEOUT")
    llm_max_retries: int = Field(default=3, alias="LLM_MAX_RETRIES")
    llm_retry_backoff_seconds: float = Field(default=1.0, alias="LLM_RETRY_BACKOFF_SECONDS")

    # --- Hallucination guard secondary validation (issue 18) ---
    # A THIRD model role, distinct from `llm_validator_model` (Antares,
    # which is narrow/vulnerability-localization only and can't produce a
    # triage arbitration verdict). This one arbitrates when the primary
    # LLM's triage verdict conflicts with the CNN/LSTM detection layer's
    # classification for the same alert — see
    # src/reasoning/hallucination_guard.py.
    #
    # The issue names Llama 3.3 (70B) as the reference model; that does
    # not fit this project's 8GB-RAM / 4GB-VRAM target hardware (see
    # DESIGN.md § LLM reasoning layer, which already dropped a Llama 3.3
    # 70B "more capable hardware" tier for the same reason). In practice
    # this should point at whatever model is actually available for
    # secondary opinions on the machine running the guard — e.g. a
    # smaller Llama 3.x variant on a teammate's GPU, or disabled via
    # `llm_secondary_validation_enabled: false` on hardware that can't
    # run a third model at all. See docs/install.md §1c.
    llm_secondary_validator_model: str = Field(default="llama3.3", alias="LLM_SECONDARY_VALIDATOR_MODEL")
    llm_secondary_validation_enabled: bool = Field(default=True, alias="LLM_SECONDARY_VALIDATION_ENABLED")
    # Larger/slower models (esp. on CPU-only or borrowed hardware) need a
    # longer budget than the default llm_request_timeout.
    llm_secondary_validation_timeout: float = Field(
        default=180.0, alias="LLM_SECONDARY_VALIDATION_TIMEOUT"
    )
    conflict_log_dsn: str = Field(default="", alias="CONFLICT_LOG_DSN")

    # --- Antares vulnerability-localization agent ---
    # The model card's recommended tool-call budget — see
    # src/reasoning/antares_client.py for why this is enforced strictly.
    antares_max_terminal_calls: int = Field(default=15, alias="ANTARES_MAX_TERMINAL_CALLS")
    # Root directory Antares' terminal tool is allowed to operate under.
    # Analysis always runs against a disposable copy of the target repo
    # inside this directory, never the host filesystem at large.
    antares_sandbox_root: str = Field(default="./sandbox", alias="ANTARES_SANDBOX_ROOT")
    antares_command_timeout: float = Field(default=15.0, alias="ANTARES_COMMAND_TIMEOUT")
    # Local path to the Antares tokenizer files (config.json, tokenizer.json,
    # etc.) for tokenizer.apply_chat_template(). Antares-350M is gated on
    # Hugging Face, so this is a local path, not a repo id — see
    # docs/install.md for how to obtain it.
    antares_tokenizer_path: str = Field(default="", alias="ANTARES_TOKENIZER_PATH")

    postgres_dsn: str = Field(..., alias="POSTGRES_DSN")

    volatility3_bin: str = Field(default="vol", alias="VOLATILITY3_BIN")
    autopsy_cli_bin: str = Field(default="autopsy-cli", alias="AUTOPSY_CLI_BIN")
    forensic_evidence_dir: str = Field(default="./evidence", alias="FORENSIC_EVIDENCE_DIR")

    agent_host: str = Field(default="127.0.0.1", alias="AGENT_HOST")
    agent_port: int = Field(default=8765, alias="AGENT_PORT")

    # --- Threat intelligence enrichment (issue 6) ---
    # DESIGN.md: TI enrichment is the only intentional outbound-to-third-party
    # call the system makes, and it must be possible to disable it entirely.
    ti_enabled: bool = Field(default=True, alias="TI_ENABLED")
    abuseipdb_api_key: str = Field(default="", alias="ABUSEIPDB_API_KEY")
    urlscan_api_key: str = Field(default="", alias="URLSCAN_API_KEY")
    otx_api_key: str = Field(default="", alias="OTX_API_KEY")

    ti_cache_backend: str = Field(default="sqlite", alias="TI_CACHE_BACKEND")  # "sqlite" | "redis"
    ti_cache_ttl_seconds: int = Field(default=3600, alias="TI_CACHE_TTL_SECONDS")
    ti_cache_sqlite_path: str = Field(default="./ti_cache.db", alias="TI_CACHE_SQLITE_PATH")
    redis_url: str = Field(default="redis://localhost:6379/0", alias="REDIS_URL")

    ti_rate_limit_per_minute: int = Field(default=30, alias="TI_RATE_LIMIT_PER_MINUTE")
    ti_max_retries: int = Field(default=3, alias="TI_MAX_RETRIES")
    ti_request_timeout: float = Field(default=10.0, alias="TI_REQUEST_TIMEOUT")

    # --- Network traffic capture (issue 7) ---
    tshark_bin: str = Field(default="tshark", alias="TSHARK_BIN")
    network_capture_interface: str = Field(default="lo", alias="NETWORK_CAPTURE_INTERFACE")
    network_flow_idle_timeout_seconds: float = Field(
        default=120.0, alias="NETWORK_FLOW_IDLE_TIMEOUT_SECONDS"
    )

    # --- Fallback model routing (issue #157, QoL#6) ---
    llm_fallback_enabled: bool = Field(default=True, alias="LLM_FALLBACK_ENABLED")
    #: Primary confidence below this routes to the fallback model. A routing
    #: trigger, not a calibrated probability -- the primary's confidence is a
    #: number it reports about itself. See docs/model_fallback.md.
    llm_fallback_confidence_threshold: float = Field(
        default=0.80, ge=0.0, le=1.0, alias="LLM_FALLBACK_CONFIDENCE_THRESHOLD"
    )
    #: Whether a primary failure (timeout, unavailable, unparseable) also
    #: routes to the fallback, separately from low confidence.
    llm_fallback_on_failure: bool = Field(default=True, alias="LLM_FALLBACK_ON_FAILURE")

    # --- SIEM / SOAR / EDR integration (issue #121, TG#6) ---
    #: Opt-in, and off by default on purpose: a misconfigured deployment must
    #: not be one setting away from sending firewall commands to real agents.
    wazuh_active_response_enabled: bool = Field(
        default=False, alias="WAZUH_ACTIVE_RESPONSE_ENABLED"
    )
    wazuh_active_response_timeout: float = Field(
        default=15.0, alias="WAZUH_ACTIVE_RESPONSE_TIMEOUT"
    )
    wazuh_enforcement_agent_id: str = Field(default="", alias="WAZUH_ENFORCEMENT_AGENT_ID")
    wazuh_identity_agent_id: str = Field(default="", alias="WAZUH_IDENTITY_AGENT_ID")
    #: Where incident and approval-request events are published for a SOAR.
    #: Empty disables publishing entirely.
    soar_webhook_url: str = Field(default="", alias="SOAR_WEBHOOK_URL")
    #: HMAC-SHA256 signing secret for outbound webhooks. Publishing refuses to
    #: run unsigned rather than sending unauthenticated incident data.
    soar_webhook_secret: str = Field(default="", alias="SOAR_WEBHOOK_SECRET")
    soar_webhook_timeout: float = Field(default=5.0, alias="SOAR_WEBHOOK_TIMEOUT")
    #: Bearer token for the inbound approval endpoint. Empty means the endpoint
    #: refuses every request, which is the correct default for an unconfigured
    #: deployment: no token, no remote approvals.
    approval_api_token: str = Field(default="", alias="APPROVAL_API_TOKEN")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Order = priority, highest first.
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            YamlConfigSource(settings_cls, yaml_path=os.environ.get("CONFIG_YAML_PATH", "config.yaml")),
            file_secret_settings,
        )


_settings_singleton: Optional[Settings] = None


def get_settings(reload: bool = False) -> Settings:
    """Return a cached Settings instance, loading it on first call."""
    global _settings_singleton
    if _settings_singleton is None or reload:
        _settings_singleton = Settings()  # type: ignore[call-arg]
    return _settings_singleton
