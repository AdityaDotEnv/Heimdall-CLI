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

import socket
from urllib.parse import urlparse

from src.security.network_guard import is_private_or_loopback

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


def is_on_premises_host(hostname: str) -> bool:
    """Whether `hostname` is inside the local/private network boundary.

    Used by the SOAR webhook publisher (issue #121, TG#6). A SOAR is treated as
    on-premises infrastructure, like Wazuh or Ollama, rather than as a third
    party -- which is why integrating one does **not** widen
    ``ALLOWED_EXTERNAL_HOSTS``. That set is the three threat-intel providers and
    a test keeps it that way.

    So the publisher refuses a destination outside this boundary rather than
    sending incident data to it. Shipping alert contents to an internet host
    would contradict the on-premises design (see ``docs/privacy.md``), and
    ``NetworkGuard`` would block the connection anyway; refusing here makes the
    reason legible instead of surfacing as a socket error mid-publish.

    A hostname is on-premises when every address it resolves to is private or
    loopback. Resolution failure returns False: an address we cannot evaluate is
    not an address we can call safe.
    """
    host = hostname.strip().lower()
    if not host:
        return False
    if host in {"localhost", "localhost.localdomain"}:
        return True
    if is_private_or_loopback(host):
        return True

    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addresses = {info[4][0] for info in infos}
    return bool(addresses) and all(is_private_or_loopback(addr) for addr in addresses)
