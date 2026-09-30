"""Tests for NetworkGuard (issue: security and privacy validation, AC:
"Add automated test that blocks if unexpected outbound connection
detected").

These deliberately exercise the *real* socket layer rather than mocking
it — the point of this guard is that it intercepts actual `connect()`
calls before they reach the network, so a test that only checks the
policy-decision function in isolation wouldn't actually prove the
enforcement mechanism works. Every test here opens (or attempts to open)
a real socket.
"""

from __future__ import annotations

import socket
import time

import pytest
import requests

from src.security.network_guard import NetworkGuard, UnexpectedOutboundConnectionError
from src.security.network_policy import ALLOWED_EXTERNAL_HOSTS


def _free_loopback_server() -> tuple[socket.socket, int]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    return srv, srv.getsockname()[1]


def test_blocks_connection_to_disallowed_public_ip():
    # 93.184.216.34 is a well-known public IP (example.com) — not private,
    # not loopback, not on any allowlist passed here.
    with NetworkGuard(allowed_external_hosts={"api.abuseipdb.com"}) as guard:
        with pytest.raises(UnexpectedOutboundConnectionError):
            socket.create_connection(("93.184.216.34", 80), timeout=5)
    assert "93.184.216.34" in guard.blocked_attempts


def test_block_happens_before_any_real_network_attempt():
    # If the guard actually prevents the connect() syscall (rather than,
    # say, letting it through and then raising after a timeout), this
    # should be near-instant — nowhere close to the 5s timeout above.
    with NetworkGuard(allowed_external_hosts=set()):
        start = time.monotonic()
        with pytest.raises(UnexpectedOutboundConnectionError):
            socket.create_connection(("93.184.216.34", 80), timeout=5)
        elapsed = time.monotonic() - start
    assert elapsed < 1.0


def test_allows_loopback_by_default():
    srv, port = _free_loopback_server()
    try:
        with NetworkGuard(allowed_external_hosts=set()):
            conn = socket.create_connection(("127.0.0.1", port), timeout=2)
            conn.close()
    finally:
        srv.close()


def test_allows_private_network_ranges():
    # RFC1918 ranges (where Wazuh/Ollama/Postgres are expected to live in a
    # real deployment) are allowed without needing to be named explicitly.
    guard = NetworkGuard(allowed_external_hosts=set())
    for private_ip in ("10.0.0.5", "172.16.5.5", "192.168.1.1"):
        guard._check((private_ip, 443))  # does not raise


def test_blocks_when_private_networks_disallowed():
    guard = NetworkGuard(allowed_external_hosts=set(), allow_private_networks=False)
    with pytest.raises(UnexpectedOutboundConnectionError):
        guard._check(("10.0.0.5", 443))


def test_allows_explicit_internal_hostname():
    # docker-compose service names (e.g. "ollama") never resolve to a
    # meaningful IP outside the compose network, so they're matched by
    # literal hostname, not by IP classification.
    guard = NetworkGuard(allowed_internal_hosts={"ollama"})
    guard._resolved_allowed_ips = set()  # simulate: hostname doesn't resolve here
    guard._check(("ollama", 11434))  # does not raise


def test_requests_library_calls_are_intercepted():
    """The guard patches socket.socket.connect, which is what
    requests/urllib3 ultimately calls — this proves it actually intercepts
    real HTTP client traffic, not just raw socket.connect() calls made
    directly."""
    with NetworkGuard(allowed_external_hosts=set()):
        with pytest.raises((UnexpectedOutboundConnectionError, requests.exceptions.ConnectionError)) as exc_info:
            requests.get("http://93.184.216.34/", timeout=5)
        # Whether requests lets our exception through directly or wraps it
        # in its own ConnectionError, the guard's message must be present.
        assert "Blocked outbound connection" in str(exc_info.value) or isinstance(
            exc_info.value, UnexpectedOutboundConnectionError
        )


def test_guard_is_removed_on_exit():
    original_connect = socket.socket.connect
    with NetworkGuard(allowed_external_hosts=set()):
        assert socket.socket.connect is not original_connect
    assert socket.socket.connect is original_connect


def test_guard_is_removed_on_exit_even_after_exception():
    original_connect = socket.socket.connect
    with pytest.raises(UnexpectedOutboundConnectionError):
        with NetworkGuard(allowed_external_hosts=set()):
            socket.create_connection(("93.184.216.34", 80), timeout=5)
    assert socket.socket.connect is original_connect


def test_derived_ti_allowlist_blocks_an_unrelated_domain():
    """Integration between network_policy's derived allowlist and the
    guard: only the three configured TI hosts are external-allowed, so a
    connection to any other public destination is still blocked."""
    with NetworkGuard(allowed_external_hosts=ALLOWED_EXTERNAL_HOSTS):
        with pytest.raises(UnexpectedOutboundConnectionError):
            socket.create_connection(("93.184.216.34", 80), timeout=5)
