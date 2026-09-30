"""Keeps the documented external-network allowlist honest against the
actual TI source code, so a new outbound destination can't be added
without this test — and by extension docs/privacy.md, which points here
— being forced to notice.
"""

from __future__ import annotations

from src.security.network_policy import ALLOWED_EXTERNAL_HOSTS, is_allowed_external_host
from src.threat_intel.sources import AbuseIPDBSource, OTXSource, URLScanSource


def test_allowlist_matches_the_three_configured_ti_sources():
    assert ALLOWED_EXTERNAL_HOSTS == frozenset(
        {"api.abuseipdb.com", "urlscan.io", "otx.alienvault.com"}
    )


def test_allowlist_covers_every_ti_source_base_url():
    """If a new TI source class is added without its host showing up here,
    that means network_policy.py's derivation missed it — this would fail
    loudly rather than silently under-covering the audit."""
    from urllib.parse import urlparse

    for source_cls in (AbuseIPDBSource, OTXSource, URLScanSource):
        hostname = urlparse(source_cls.BASE_URL).hostname
        assert hostname is not None
        assert is_allowed_external_host(hostname), f"{source_cls.__name__}'s host {hostname} not in allowlist"


def test_is_allowed_external_host_is_case_insensitive():
    assert is_allowed_external_host("API.ABUSEIPDB.COM")
    assert is_allowed_external_host("Api.AbuseIPDB.com")


def test_random_unrelated_domain_is_not_allowed():
    for domain in ("evil.example.com", "pastebin.com", "attacker-c2.net", "wazuh.example.com"):
        assert not is_allowed_external_host(domain)
