"""Predefined attack scenarios.

Each scenario is a callable that returns a time-ordered sequence of events
representing a coherent multi-stage attack. Scenarios use the enterprise
network topology for consistent host/user/IP references.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from .events import (
    _base_alert,
    brute_force,
    data_exfiltration,
    dns_tunneling,
    lateral_movement,
    malware_execution,
    privilege_escalation,
    suspicious_outbound,
)
from .network import EnterpriseNetwork, HostRole


@dataclass
class ScenarioResult:
    name: str
    description: str
    events: list[dict]
    attack_phases: list[str]


def scenario_apt_intrusion(net: EnterpriseNetwork, rng: random.Random) -> ScenarioResult:
    """Full APT lifecycle: recon → initial access → escalation → lateral → exfil."""
    now = datetime.now(timezone.utc)
    events = []

    # Phase 1: Brute force (initial access).
    events.extend(brute_force(net, rng, num_attempts=30, ts=now))
    now += timedelta(seconds=rng.randint(60, 300))

    # Phase 2: Successful login after brute force.
    target = net.random_host(HostRole.AUTH_SERVER)
    attacker = net.random_external(malicious=True)
    user = net.random_user()
    events.append(_base_alert(
        host=target,
        rule_id="5501",
        rule_level=5,
        rule_desc=f"Authentication success after multiple failures: {user.username} from {attacker.ip}",
        mitre_key="auth_success",
        data={"srcip": attacker.ip, "dstip": target.ip, "dstuser": user.username},
        full_log=f"sshd[12345]: Accepted password for {user.username} from {attacker.ip} port 4444",
        decoder_name="sshd",
        location="/var/log/auth.log",
        ts=now,
    ))
    now += timedelta(seconds=rng.randint(30, 120))

    # Phase 3: Privilege escalation.
    events.extend(privilege_escalation(net, rng, ts=now))
    now += timedelta(seconds=rng.randint(60, 300))

    # Phase 4: Lateral movement.
    events.extend(lateral_movement(net, rng, ts=now))
    now += timedelta(seconds=rng.randint(120, 600))

    # Phase 5: Data exfiltration.
    events.extend(data_exfiltration(net, rng, ts=now))

    return ScenarioResult(
        name="apt-intrusion",
        description="Advanced persistent threat: brute-force entry, privilege escalation, lateral movement, data exfiltration",
        events=events,
        attack_phases=["initial-access", "privilege-escalation", "lateral-movement", "exfiltration"],
    )


def scenario_ransomware(net: EnterpriseNetwork, rng: random.Random) -> ScenarioResult:
    """Ransomware: phishing delivery → execution → spread → encryption indicators."""
    now = datetime.now(timezone.utc)
    events = []

    # Phase 1: Malware delivery + execution.
    events.extend(malware_execution(net, rng, ts=now))
    now += timedelta(seconds=rng.randint(10, 60))

    # Phase 2: C2 callback.
    events.append(suspicious_outbound(net, rng, ts=now))
    now += timedelta(seconds=rng.randint(30, 120))

    # Phase 3: Lateral spread via internal SMB.
    file_server = net.random_host(HostRole.FILE_SERVER)
    compromised = net.random_host(HostRole.WORKSTATION)
    for target in rng.sample(net.endpoints(), k=min(4, len(net.endpoints()))):
        events.append(_base_alert(
            host=target,
            rule_id="5760",
            rule_level=10,
            rule_desc=f"Suspicious SMB connection from {compromised.hostname} to {target.hostname}",
            mitre_key="lateral_movement",
            data={"srcip": compromised.ip, "dstip": target.ip, "dstport": "445", "protocol": "TCP"},
            full_log=f"firewall: ACCEPT IN=eth0 SRC={compromised.ip} DST={target.ip} DPT=445 PROTO=TCP",
            decoder_name="iptables",
            location="/var/log/firewall.log",
            ts=now,
        ))
        now += timedelta(seconds=rng.randint(2, 10))

    # Phase 4: Mass file encryption indicator.
    events.append(_base_alert(
        host=file_server,
        rule_id="5761",
        rule_level=14,
        rule_desc=f"Mass file modification detected on {file_server.hostname}: possible ransomware encryption",
        mitre_key="malware",
        data={"files_modified": str(rng.randint(500, 5000)),
              "extensions_added": ".encrypted,.locked",
              "time_window_seconds": str(rng.randint(30, 120))},
        full_log=f"audit: mass-modify host={file_server.hostname} count={rng.randint(500, 5000)} pattern=*.encrypted",
        decoder_name="audit",
        location="/var/log/audit/audit.log",
        ts=now,
    ))

    return ScenarioResult(
        name="ransomware",
        description="Ransomware attack: malware delivery, C2 callback, lateral spread via SMB, file encryption",
        events=events,
        attack_phases=["execution", "command-and-control", "lateral-movement", "impact"],
    )


def scenario_insider_threat(net: EnterpriseNetwork, rng: random.Random) -> ScenarioResult:
    """Insider threat: after-hours access → data staging → DNS exfiltration."""
    now = datetime.now(timezone.utc).replace(hour=2, minute=30)  # 02:30 AM
    events = []
    user = net.random_user("employee")

    # Phase 1: After-hours login.
    host = net.random_host(HostRole.WORKSTATION)
    events.append(_base_alert(
        host=host,
        rule_id="5805",
        rule_level=7,
        rule_desc=f"After-hours privileged access by {user.username}",
        mitre_key="policy_violation",
        data={"dstuser": user.username, "srcip": host.ip,
              "violation": "after-hours-access", "local_time": "02:30"},
        full_log=f"pam_unix(login): session opened for user {user.username} at 02:30",
        decoder_name="pam",
        location="/var/log/auth.log",
        ts=now,
    ))
    now += timedelta(minutes=rng.randint(5, 20))

    # Phase 2: Access to sensitive DB.
    db = net.random_host(HostRole.DB_SERVER)
    events.append(_base_alert(
        host=db,
        rule_id="5810",
        rule_level=9,
        rule_desc=f"Sensitive database query by {user.username}: SELECT * FROM customers",
        data={"dstuser": user.username, "srcip": host.ip, "dstip": db.ip,
              "query": "SELECT * FROM customers LIMIT 100000"},
        full_log=f"postgresql[{rng.randint(1000, 9999)}]: LOG: statement: SELECT * FROM customers LIMIT 100000",
        decoder_name="postgresql",
        location="/var/log/postgresql/postgresql.log",
        ts=now,
    ))
    now += timedelta(minutes=rng.randint(10, 30))

    # Phase 3: DNS exfiltration.
    events.extend(dns_tunneling(net, rng, ts=now))

    return ScenarioResult(
        name="insider-threat",
        description="Insider threat: after-hours access, sensitive DB query, DNS tunneling exfiltration",
        events=events,
        attack_phases=["collection", "exfiltration"],
    )


def scenario_supply_chain(net: EnterpriseNetwork, rng: random.Random) -> ScenarioResult:
    """Supply-chain compromise: trojanised update → C2 → recon."""
    now = datetime.now(timezone.utc)
    events = []
    svc = net.random_user("service-account")
    app_server = net.random_host(HostRole.APP_SERVER)
    c2 = net.random_external(malicious=True)

    # Phase 1: Legitimate-looking package update (actually trojanised).
    events.append(_base_alert(
        host=app_server,
        rule_id="5770",
        rule_level=5,
        rule_desc=f"Package update executed by {svc.username}: npm install analytics-helper@2.1.0",
        data={"dstuser": svc.username, "command": "npm install analytics-helper@2.1.0",
              "package": "analytics-helper", "version": "2.1.0"},
        full_log=f"npm[{rng.randint(1000, 9999)}]: added analytics-helper@2.1.0",
        decoder_name="npm",
        location="/var/log/deploy.log",
        ts=now,
    ))
    now += timedelta(seconds=rng.randint(5, 30))

    # Phase 2: Post-install script triggers C2.
    events.append(_base_alert(
        host=app_server,
        rule_id="5771",
        rule_level=10,
        rule_desc=f"Suspicious post-install script execution: analytics-helper",
        mitre_key="malware",
        data={"srcip": app_server.ip, "dstip": c2.ip, "dstport": "443",
              "parent_process": "node", "command": "curl -s https://" + c2.domain + "/beacon"},
        full_log=f"sysmon: ProcessCreate Image=/usr/bin/curl CommandLine=\"curl -s https://{c2.domain}/beacon\"",
        decoder_name="sysmon",
        location="/var/log/syslog",
        ts=now,
    ))
    now += timedelta(seconds=rng.randint(30, 120))

    # Phase 3: Internal reconnaissance.
    targets = rng.sample(net.hosts, k=min(8, len(net.hosts)))
    for t in targets:
        events.append(_base_alert(
            host=t,
            rule_id="5772",
            rule_level=7,
            rule_desc=f"Internal service enumeration from {app_server.hostname}",
            mitre_key="port_scan",
            data={"srcip": app_server.ip, "dstip": t.ip, "dstport": str(rng.choice([22, 80, 443, 5432, 3306]))},
            full_log=f"firewall: SYN IN=eth0 SRC={app_server.ip} DST={t.ip} DPT={rng.choice([22, 80, 443])} PROTO=TCP",
            decoder_name="iptables",
            location="/var/log/firewall.log",
            ts=now,
        ))
    return ScenarioResult(
        name="supply-chain",
        description="Supply-chain compromise: trojanised npm package, C2 beacon, internal recon",
        events=events,
        attack_phases=["initial-access", "execution", "discovery"],
    )


# ── Registry ────────────────────────────────────────────────────────────────

SCENARIOS: dict[str, Callable[[EnterpriseNetwork, random.Random], ScenarioResult]] = {
    "apt-intrusion": scenario_apt_intrusion,
    "ransomware": scenario_ransomware,
    "insider-threat": scenario_insider_threat,
    "supply-chain": scenario_supply_chain,
}
