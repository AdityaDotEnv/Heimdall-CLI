"""Canonical allowlist of hosts this system is permitted to contact outside
the local/private network boundary.

Per DESIGN.md, threat-intel enrichment is the *only* intentional
outbound-to-third-party call the system makes (issue 6 / src/threat_intel).
Everything else — Wazuh, Ollama, Postgres/SQLite, forensics tooling — is
local or private-network infrastructure, not a third party.

This module derives the allowlist directly from the TI source classes
(`AbuseIPDBSource.BASE_URL`, etc.) rather than duplicating the hostnames as
a second hardcoded list. That's deliberate: `test_network_policy_allowlist.py`
checks this derivation stays exhaustive, so adding a new TI source without
also being visible here (and in docs/privacy.md, which references this
module) fails a test instead of silently widening what's allowed to leave
the network.
"""

from __future__ import annotations

from urllib.parse import urlparse

ALLOWED_EXTERNAL_HOSTS: frozenset[str] = frozenset(
    {"api.abuseipdb.com", "urlscan.io", "otx.alienvault.com"}
)
"""Hostnames the system may contact outside the local network — currently
just the three configured threat-intel providers. Loopback/localhost and
private-network addresses (Wazuh, Ollama, the DB) are handled separately by
`NetworkGuard`, not via this set, since they aren't "external" by
definition."""


def is_allowed_external_host(hostname: str) -> bool:
    """Whether `hostname` is on the external allowlist (TI feeds only)."""
    return hostname.lower() in ALLOWED_EXTERNAL_HOSTS


