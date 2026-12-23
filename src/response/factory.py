"""Build the configured response executor without weakening its safe default."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from src.response.actions import ResponseExecutor
from src.response.allowlist import AssetAllowlist
from src.response.backend import WazuhActiveResponseBackend
from src.wazuh.client import WazuhClient


def build_response_executor(settings: Any) -> ResponseExecutor:
    """Create a simulated executor, or an explicitly enabled Wazuh executor.

    Real active response stays opt-in. If enabled, incomplete connection
    settings fail closed instead of silently falling back to simulation (or
    pretending that a requested containment reached Wazuh).
    """
    allowlist = AssetAllowlist.from_settings(settings)
    if not bool(getattr(settings, "wazuh_active_response_enabled", False)):
        return ResponseExecutor(allowlist=allowlist)

    base_url = str(getattr(settings, "wazuh_api_url", "") or "").strip()
    username = str(getattr(settings, "wazuh_api_user", "") or "").strip()
    password = str(getattr(settings, "wazuh_api_password", "") or "")
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Wazuh active response requires a valid WAZUH_API_URL")
    if not username or not password:
        raise ValueError(
            "Wazuh active response requires non-empty WAZUH_API_USER and WAZUH_API_PASSWORD"
        )

    client = WazuhClient(
        base_url=base_url,
        username=username,
        password=password,
        verify_tls=bool(getattr(settings, "wazuh_verify_tls", True)),
        timeout=float(getattr(settings, "wazuh_active_response_timeout", 15.0)),
    )
    backend = WazuhActiveResponseBackend(
        client,
        enforcement_agent_id=(getattr(settings, "wazuh_enforcement_agent_id", "") or None),
        identity_agent_id=(getattr(settings, "wazuh_identity_agent_id", "") or None),
    )
    return ResponseExecutor(backend=backend, allowlist=allowlist)
