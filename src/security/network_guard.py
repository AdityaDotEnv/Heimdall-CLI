"""NetworkGuard — a context manager that enforces the network allowlist at
the socket layer.

`requests`/urllib3 (used by every HTTP client in this codebase — Wazuh,
Ollama, and the three TI sources) resolve the target hostname themselves
and call `socket.socket.connect()` with the already-resolved IP address,
not the original hostname string. So this guard checks connection targets
two ways:

1. If the target is a private-network or loopback IP (RFC1918 / ::1 /
   127.0.0.0/8) — allow. Wazuh, Ollama, and Postgres are expected to live
   here, whatever hostname or docker-compose service name they're reached
   through.
2. Otherwise, the target must resolve to one of the explicitly allowed
   hostnames (external TI feeds + any internal hostnames passed in) — the
   guard resolves those hostnames itself at activation time and matches
   both the literal hostname and its current IPs, so it works whether the
   caller connects to a hostname directly or an already-resolved IP.

Anything else raises `UnexpectedOutboundConnectionError` *before* the real
`connect()` syscall runs — no traffic reaches an unapproved destination
even transiently.

This is deliberately opt-in (a context manager you wrap around a run),
not a global monkeypatch installed at import time: forcing it onto every
test in the suite risks false positives from tooling this module knows
nothing about (test servers, mocking layers), which would make the guard
something people learn to route around rather than trust. See
tests/security/test_network_guard.py for the enforcement tests, and
scripts/network_audit.py for the tcpdump-based live-pipeline audit this
complements.
"""

from __future__ import annotations

import logging
import socket
from ipaddress import ip_address, ip_network
from typing import Iterable, Optional

logger = logging.getLogger(__name__)


class UnexpectedOutboundConnectionError(RuntimeError):
    """Raised when code under a NetworkGuard attempts to connect somewhere
    not on the allowlist."""


_PRIVATE_AND_LOOPBACK_NETWORKS = (
    ip_network("127.0.0.0/8"),
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("::1/128"),
    ip_network("fc00::/7"),
)


def _is_private_or_loopback(host: str) -> bool:
    """True if `host` is a literal IP in a private or loopback range.
    False (not an error) for hostnames — those are handled separately via
    the resolved-hostname allowlist."""
    try:
        addr = ip_address(host)
    except ValueError:
        return False
    return any(addr in network for network in _PRIVATE_AND_LOOPBACK_NETWORKS)


def _resolve_best_effort(hostnames: Iterable[str]) -> set[str]:
    """Resolve each hostname to its current IP addresses. A hostname that
    fails to resolve (offline machine, restricted DNS in a sandboxed test
    environment, transient failure) is skipped with a warning rather than
    raising — it isn't reachable either way, so it can't cost us a false
    allow, and failing guard *construction* over it would be worse than
    the guard being briefly less permissive than intended."""
    resolved: set[str] = set()
    for host in hostnames:
        try:
            for info in socket.getaddrinfo(host, None):
                resolved.add(info[4][0])
        except OSError as exc:
            logger.warning("network_guard: could not resolve '%s' for the allowlist: %s", host, exc)
    return resolved


def _host_from_address(address) -> Optional[str]:
    # AF_INET/AF_INET6 addresses are (host, port[, ...]) tuples. Anything
    # else (e.g. an AF_UNIX path, a bare string) isn't a network
    # destination this guard cares about.
    if isinstance(address, tuple) and address:
        return address[0]
    return None


def is_private_or_loopback(host: str) -> bool:
    """Public form of the guard's private-range test.

    Exposed for callers that must make the same judgement *before* attempting
    a connection -- the outbound webhook publisher refuses a destination the
    guard would block, so the refusal carries a useful message instead of
    surfacing as a socket error from inside a publish (issue #121).
    """
    return _is_private_or_loopback(host)


class NetworkGuard:
    """Blocks any outbound socket connection whose destination isn't
    private/loopback or on the explicit allowlist, for the duration of a
    `with` block."""

    def __init__(
        self,
        allowed_external_hosts: Iterable[str] = (),
        allowed_internal_hosts: Iterable[str] = (),
        allow_private_networks: bool = True,
    ) -> None:
        self.allowed_external_hosts = frozenset(h.lower() for h in allowed_external_hosts)
        self.allowed_internal_hosts = frozenset(h.lower() for h in allowed_internal_hosts)
        self.allow_private_networks = allow_private_networks

        self._allowed_hostnames = self.allowed_external_hosts | self.allowed_internal_hosts
        self._resolved_allowed_ips: set[str] = set()

        self.blocked_attempts: list[str] = []
        self._orig_connect = None
        self._orig_connect_ex = None

    def _check(self, address) -> None:
        host = _host_from_address(address)
        if host is None:
            return
        host_l = str(host).lower()

        if self.allow_private_networks and _is_private_or_loopback(host_l):
            return
        if host_l in self._allowed_hostnames:
            return
        if host_l in self._resolved_allowed_ips:
            return

        self.blocked_attempts.append(host_l)
        raise UnexpectedOutboundConnectionError(
            f"Blocked outbound connection to '{host_l}' — not private/loopback and not on the "
            f"allowlist (external: {sorted(self.allowed_external_hosts)}, "
            f"internal: {sorted(self.allowed_internal_hosts)})."
        )

    def __enter__(self) -> "NetworkGuard":
        # Resolved fresh on entry, not at construction — DNS state can
        # change between when a guard is built and when it's actually used.
        self._resolved_allowed_ips = _resolve_best_effort(self._allowed_hostnames)

        self._orig_connect = socket.socket.connect
        self._orig_connect_ex = socket.socket.connect_ex
        guard = self
        orig_connect = self._orig_connect
        orig_connect_ex = self._orig_connect_ex

        def guarded_connect(sock_self, address):
            guard._check(address)
            return orig_connect(sock_self, address)

        def guarded_connect_ex(sock_self, address):
            guard._check(address)
            return orig_connect_ex(sock_self, address)

        socket.socket.connect = guarded_connect
        socket.socket.connect_ex = guarded_connect_ex
        return self

    def __exit__(self, *exc_info) -> bool:
        if self._orig_connect is not None:
            socket.socket.connect = self._orig_connect
        if self._orig_connect_ex is not None:
            socket.socket.connect_ex = self._orig_connect_ex
        return False
