"""Enterprise network topology model.

Defines the simulated organisational network: hosts, users, subnets, services.
Configurable host count and role distribution. Deterministic when seeded.
"""

from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class HostRole(str, Enum):
    WORKSTATION = "workstation"
    LAPTOP = "laptop"
    APP_SERVER = "app-server"
    DB_SERVER = "db-server"
    DNS_SERVER = "dns-server"
    WEB_SERVER = "web-server"
    FILE_SERVER = "file-server"
    MAIL_SERVER = "mail-server"
    AUTH_SERVER = "auth-server"
    ADMIN_ENDPOINT = "admin-endpoint"
    JUMP_HOST = "jump-host"


class Subnet(str, Enum):
    CORPORATE = "10.1.0.0/16"
    DMZ = "172.16.0.0/24"
    SERVER = "10.2.0.0/24"
    ADMIN = "10.3.0.0/24"
    GUEST = "192.168.100.0/24"


@dataclass
class User:
    username: str
    display_name: str
    department: str
    role: str  # employee | admin | service-account
    primary_host_id: Optional[str] = None


@dataclass
class Host:
    id: str
    hostname: str
    ip: str
    role: HostRole
    os: str
    subnet: Subnet
    agent_id: str = ""
    services: list[str] = field(default_factory=list)


@dataclass
class ExternalEntity:
    ip: str
    domain: str
    is_malicious: bool = False
    label: str = ""  # e.g. "known-c2", "cdn", "partner-api"


# Role-distribution weights (fraction of total hosts).
_DEFAULT_ROLE_WEIGHTS: dict[HostRole, float] = {
    HostRole.WORKSTATION: 0.40,
    HostRole.LAPTOP: 0.20,
    HostRole.APP_SERVER: 0.08,
    HostRole.DB_SERVER: 0.04,
    HostRole.DNS_SERVER: 0.02,
    HostRole.WEB_SERVER: 0.06,
    HostRole.FILE_SERVER: 0.03,
    HostRole.MAIL_SERVER: 0.02,
    HostRole.AUTH_SERVER: 0.02,
    HostRole.ADMIN_ENDPOINT: 0.05,
    HostRole.JUMP_HOST: 0.02,
}

_ROLE_TO_SUBNET: dict[HostRole, Subnet] = {
    HostRole.WORKSTATION: Subnet.CORPORATE,
    HostRole.LAPTOP: Subnet.CORPORATE,
    HostRole.APP_SERVER: Subnet.SERVER,
    HostRole.DB_SERVER: Subnet.SERVER,
    HostRole.DNS_SERVER: Subnet.SERVER,
    HostRole.WEB_SERVER: Subnet.DMZ,
    HostRole.FILE_SERVER: Subnet.SERVER,
    HostRole.MAIL_SERVER: Subnet.DMZ,
    HostRole.AUTH_SERVER: Subnet.SERVER,
    HostRole.ADMIN_ENDPOINT: Subnet.ADMIN,
    HostRole.JUMP_HOST: Subnet.ADMIN,
}

_ROLE_TO_OS: dict[HostRole, list[str]] = {
    HostRole.WORKSTATION: ["Windows 10", "Windows 11"],
    HostRole.LAPTOP: ["Windows 11", "macOS Sonoma"],
    HostRole.APP_SERVER: ["Ubuntu 22.04", "RHEL 9"],
    HostRole.DB_SERVER: ["Ubuntu 22.04", "RHEL 9"],
    HostRole.DNS_SERVER: ["Ubuntu 22.04"],
    HostRole.WEB_SERVER: ["Ubuntu 22.04", "Debian 12"],
    HostRole.FILE_SERVER: ["Windows Server 2022"],
    HostRole.MAIL_SERVER: ["Ubuntu 22.04"],
    HostRole.AUTH_SERVER: ["Windows Server 2022", "RHEL 9"],
    HostRole.ADMIN_ENDPOINT: ["Ubuntu 22.04", "Windows 11"],
    HostRole.JUMP_HOST: ["Ubuntu 22.04"],
}

_ROLE_TO_SERVICES: dict[HostRole, list[str]] = {
    HostRole.WORKSTATION: [],
    HostRole.LAPTOP: [],
    HostRole.APP_SERVER: ["tomcat", "nginx", "node"],
    HostRole.DB_SERVER: ["postgresql", "mysql"],
    HostRole.DNS_SERVER: ["bind9"],
    HostRole.WEB_SERVER: ["nginx", "apache"],
    HostRole.FILE_SERVER: ["smb", "nfs"],
    HostRole.MAIL_SERVER: ["postfix", "dovecot"],
    HostRole.AUTH_SERVER: ["ldap", "kerberos"],
    HostRole.ADMIN_ENDPOINT: ["ssh"],
    HostRole.JUMP_HOST: ["ssh"],
}

_DEPARTMENTS = [
    "Engineering", "Finance", "HR", "Legal", "Marketing",
    "Operations", "Sales", "Security", "IT", "Executive",
]

_FIRST_NAMES = [
    "Alice", "Bob", "Carol", "Dave", "Eve", "Frank", "Grace",
    "Hank", "Ivy", "Jack", "Karen", "Leo", "Mia", "Nate",
    "Olivia", "Pat", "Quinn", "Rosa", "Sam", "Tina",
]

_LAST_NAMES = [
    "Adams", "Brown", "Chen", "Davis", "Evans", "Foster",
    "Garcia", "Harris", "Ivanov", "Jones", "Kim", "Lopez",
    "Martinez", "Nguyen", "Ortiz", "Park", "Quinn", "Roberts",
    "Smith", "Taylor",
]


# Malicious external IPs / domains for attack scenarios.
_MALICIOUS_EXTERNALS = [
    ExternalEntity("198.51.100.77", "c2-relay.evil.example", True, "known-c2"),
    ExternalEntity("203.0.113.42", "exfil-drop.darknet.example", True, "exfil-drop"),
    ExternalEntity("198.51.100.200", "scanner.shodan-like.example", True, "mass-scanner"),
    ExternalEntity("203.0.113.99", "phish-kit.example", True, "phishing-infra"),
    ExternalEntity("198.51.100.123", "cryptominer-pool.example", True, "mining-pool"),
]

_BENIGN_EXTERNALS = [
    ExternalEntity("93.184.216.34", "example.com", False, "cdn"),
    ExternalEntity("142.250.80.46", "google.com", False, "search"),
    ExternalEntity("151.101.1.140", "github.com", False, "code-hosting"),
    ExternalEntity("104.18.32.68", "cloudflare.com", False, "cdn"),
    ExternalEntity("52.216.100.50", "aws.amazon.com", False, "cloud-provider"),
    ExternalEntity("20.190.151.68", "login.microsoftonline.com", False, "auth-provider"),
    ExternalEntity("157.240.1.35", "graph.facebook.com", False, "social"),
    ExternalEntity("204.79.197.200", "bing.com", False, "search"),
]


class EnterpriseNetwork:
    """Builds and holds the full simulated enterprise environment."""

    def __init__(
        self,
        num_hosts: int = 50,
        num_users: int | None = None,
        rng: random.Random | None = None,
    ):
        self.rng = rng or random.Random()
        self.num_hosts = max(num_hosts, 10)
        self.num_users = num_users or max(int(self.num_hosts * 0.8), 5)

        self.hosts: list[Host] = []
        self.users: list[User] = []
        self.malicious_externals = list(_MALICIOUS_EXTERNALS)
        self.benign_externals = list(_BENIGN_EXTERNALS)

        self._subnet_counters: dict[Subnet, int] = {s: 10 for s in Subnet}
        self._build_hosts()
        self._build_users()

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def _next_ip(self, subnet: Subnet) -> str:
        net = ipaddress.ip_network(subnet.value, strict=False)
        offset = self._subnet_counters[subnet]
        self._subnet_counters[subnet] = offset + 1
        return str(net.network_address + offset)

    def _build_hosts(self) -> None:
        roles = list(_DEFAULT_ROLE_WEIGHTS.keys())
        weights = [_DEFAULT_ROLE_WEIGHTS[r] for r in roles]
        chosen_roles = self.rng.choices(roles, weights=weights, k=self.num_hosts)

        # Guarantee at least one of each infrastructure role.
        infra_roles = [
            HostRole.DNS_SERVER, HostRole.AUTH_SERVER,
            HostRole.WEB_SERVER, HostRole.DB_SERVER,
        ]
        for i, role in enumerate(infra_roles):
            if role not in chosen_roles:
                chosen_roles[i] = role

        for idx, role in enumerate(chosen_roles):
            agent_id = f"{idx + 1:03d}"
            subnet = _ROLE_TO_SUBNET[role]
            ip = self._next_ip(subnet)
            os_choice = self.rng.choice(_ROLE_TO_OS[role])
            services = list(_ROLE_TO_SERVICES.get(role, []))
            hostname = f"{role.value}-{agent_id}"
            self.hosts.append(Host(
                id=f"host-{agent_id}",
                hostname=hostname,
                ip=ip,
                role=role,
                os=os_choice,
                subnet=subnet,
                agent_id=agent_id,
                services=services,
            ))

    def _build_users(self) -> None:
        for i in range(self.num_users):
            first = self.rng.choice(_FIRST_NAMES)
            last = self.rng.choice(_LAST_NAMES)
            username = f"{first[0].lower()}{last.lower()}{i}"
            dept = self.rng.choice(_DEPARTMENTS)
            role = "admin" if dept in ("IT", "Security") and self.rng.random() < 0.3 else "employee"
            workstations = [h for h in self.hosts if h.role in (HostRole.WORKSTATION, HostRole.LAPTOP)]
            primary = self.rng.choice(workstations).id if workstations else None
            self.users.append(User(
                username=username,
                display_name=f"{first} {last}",
                department=dept,
                role=role,
                primary_host_id=primary,
            ))
        # Service accounts.
        for svc_name in ("svc-backup", "svc-monitor", "svc-deploy", "svc-scheduler"):
            self.users.append(User(
                username=svc_name,
                display_name=svc_name,
                department="IT",
                role="service-account",
            ))

    # ------------------------------------------------------------------
    # Lookup helpers
    # ------------------------------------------------------------------

    def random_host(self, role: HostRole | None = None) -> Host:
        pool = [h for h in self.hosts if h.role == role] if role else self.hosts
        if not pool:
            pool = self.hosts
        return self.rng.choice(pool)

    def random_user(self, role_filter: str | None = None) -> User:
        pool = [u for u in self.users if u.role == role_filter] if role_filter else self.users
        if not pool:
            pool = self.users
        return self.rng.choice(pool)

    def random_external(self, malicious: bool = False) -> ExternalEntity:
        pool = self.malicious_externals if malicious else self.benign_externals
        return self.rng.choice(pool)

    def servers(self) -> list[Host]:
        return [h for h in self.hosts if "server" in h.role.value or h.role == HostRole.JUMP_HOST]

    def endpoints(self) -> list[Host]:
        return [h for h in self.hosts if h.role in (HostRole.WORKSTATION, HostRole.LAPTOP, HostRole.ADMIN_ENDPOINT)]

    def summary(self) -> dict:
        from collections import Counter
        role_counts = Counter(h.role.value for h in self.hosts)
        return {
            "total_hosts": len(self.hosts),
            "total_users": len(self.users),
            "role_distribution": dict(role_counts),
            "subnets": [s.value for s in Subnet],
            "malicious_externals": len(self.malicious_externals),
            "benign_externals": len(self.benign_externals),
        }
