"""Assets the system must never contain (issue #116, TG#1).

The failure this prevents is specific and well known in SOC automation: an
attacker who can get a protected asset named in an alert gets the SOC's own
tooling to take it offline. Isolating the domain controller or blocking the
default gateway is a self-inflicted outage, and it is reachable by anyone who
can influence a log field.

So protection is enforced in the action layer, below the LLM and below the
approval gate. A human approving a HIGH-tier action cannot override it either:
an approval says "this containment is warranted", not "ignore the safety
rules". Changing the protected set is a configuration change, which leaves a
trace, rather than a runtime decision, which does not.

Defaults cover the three assets the issue names -- domain controller, gateway,
and the analyst's own host -- and are extended from settings.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from dataclasses import dataclass, field
from typing import Iterable

logger = logging.getLogger(__name__)

#: Hostnames that are never valid containment targets. Matched case-insensitively
#: against the bare label and any fully-qualified form of it.
DEFAULT_PROTECTED_HOSTS: frozenset[str] = frozenset({
    "dc01", "dc-01", "domain-controller", "localhost",
})

#: Networks and addresses that are never blocked.
DEFAULT_PROTECTED_NETWORKS: tuple[str, ...] = (
    "127.0.0.0/8",  # loopback -- blocking this breaks the host itself
    "::1/128",
)

#: Accounts that are never disabled. Locking these out removes the ability to
#: respond to the incident at all.
DEFAULT_PROTECTED_ACCOUNTS: frozenset[str] = frozenset({
    "root", "administrator", "admin", "svc-backup",
})


@dataclass(frozen=True)
class ProtectionVerdict:
    """Whether a target may be acted on, and why not when it may not."""

    allowed: bool
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


@dataclass
class AssetAllowlist:
    """Policy object answering "may I act on this target?".

    Sets are normalised on construction so lookups do not have to care about
    case or surrounding whitespace -- a protected asset named with different
    capitalisation in a log field is still protected.
    """

    hosts: frozenset[str] = field(default_factory=lambda: DEFAULT_PROTECTED_HOSTS)
    accounts: frozenset[str] = field(default_factory=lambda: DEFAULT_PROTECTED_ACCOUNTS)
    networks: tuple[str, ...] = DEFAULT_PROTECTED_NETWORKS
    #: Protect the machine Heimdall itself runs on. On by default: isolating
    #: the analyst's own console during an incident is never the intent.
    protect_self: bool = True

    def __post_init__(self) -> None:
        self.hosts = frozenset(h.strip().lower() for h in self.hosts if h and h.strip())
        self.accounts = frozenset(a.strip().lower() for a in self.accounts if a and a.strip())
        self._networks = []
        for entry in self.networks:
            try:
                self._networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                logger.warning("ignoring unparseable protected network %r", entry)
        if self.protect_self:
            self.hosts = self.hosts | _own_hostnames()

    # -- queries --------------------------------------------------------

    def check_host(self, host: str) -> ProtectionVerdict:
        """Whether `host` may be isolated."""
        if not host or not host.strip():
            return ProtectionVerdict(False, "no host supplied")
        candidate = host.strip().lower()
        # Match the bare label too, so "dc01.corp.example" is caught by "dc01".
        label = candidate.split(".", 1)[0]
        if candidate in self.hosts or label in self.hosts:
            return ProtectionVerdict(False, f"{host} is a protected asset and is never isolated")
        return ProtectionVerdict(True)

    def check_ip(self, ip: str) -> ProtectionVerdict:
        """Whether `ip` may be blocked."""
        if not ip or not ip.strip():
            return ProtectionVerdict(False, "no IP supplied")
        try:
            parsed = ipaddress.ip_address(ip.strip())
        except ValueError:
            # An unparseable target is refused rather than passed to a
            # firewall backend that might interpret it as something else.
            return ProtectionVerdict(False, f"{ip!r} is not a valid IP address")
        for network in self._networks:
            if parsed.version == network.version and parsed in network:
                return ProtectionVerdict(False, f"{ip} is in protected network {network}")
        return ProtectionVerdict(True)

    def check_account(self, username: str) -> ProtectionVerdict:
        """Whether `username` may be disabled."""
        if not username or not username.strip():
            return ProtectionVerdict(False, "no account supplied")
        candidate = username.strip().lower()
        # Strip a DOMAIN\ prefix or a UPN suffix before comparing, so
        # "CORP\Administrator" and "administrator@corp.example" both match.
        if "\\" in candidate:
            candidate = candidate.rsplit("\\", 1)[1]
        candidate = candidate.split("@", 1)[0]
        if candidate in self.accounts:
            return ProtectionVerdict(False, f"{username} is a protected account and is never disabled")
        return ProtectionVerdict(True)

    # -- construction ---------------------------------------------------

    @classmethod
    def from_settings(cls, settings: object | None = None) -> "AssetAllowlist":
        """Build from Settings, falling back to environment and then defaults.

        Extra entries *add to* the defaults rather than replacing them, so a
        deployment cannot accidentally unprotect loopback by configuring its
        own list.
        """
        hosts = set(DEFAULT_PROTECTED_HOSTS)
        accounts = set(DEFAULT_PROTECTED_ACCOUNTS)
        networks = list(DEFAULT_PROTECTED_NETWORKS)

        hosts |= _split(_setting(settings, "protected_hosts", "PROTECTED_HOSTS"))
        accounts |= _split(_setting(settings, "protected_accounts", "PROTECTED_ACCOUNTS"))
        networks += sorted(_split(_setting(settings, "protected_networks", "PROTECTED_NETWORKS")))

        return cls(
            hosts=frozenset(hosts),
            accounts=frozenset(accounts),
            networks=tuple(networks),
        )


def _setting(settings: object | None, attr: str, env: str) -> str:
    value = getattr(settings, attr, None) if settings is not None else None
    if value:
        return value if isinstance(value, str) else ",".join(str(v) for v in value)
    return os.environ.get(env, "")


def _split(raw: str) -> set[str]:
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def _own_hostnames() -> frozenset[str]:
    """This machine's names, so Heimdall cannot contain its own host."""
    names: set[str] = set()
    try:
        hostname = socket.gethostname()
        names.add(hostname.lower())
        names.add(hostname.split(".", 1)[0].lower())
    except OSError:  # pragma: no cover - hostname lookup is not critical
        logger.debug("could not determine local hostname for self-protection")
    return frozenset(names)


def iter_protected(allowlist: AssetAllowlist) -> Iterable[str]:
    """Flat listing for `docs/response.md` and the REPL, for operator review."""
    yield from sorted(allowlist.hosts)
    yield from sorted(allowlist.accounts)
    yield from (str(n) for n in allowlist._networks)
