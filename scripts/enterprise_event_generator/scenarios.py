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
    GROUND_TRUTH_KEY,
    _base_alert,
    label,
    brute_force,
    data_exfiltration,
    dns_tunneling,
    lateral_movement,
    malware_execution,
    privilege_escalation,
    suspicious_outbound,
)
from .network import EnterpriseNetwork, HostRole


def _mark(events: list[dict], *, scenario: str, stage: str, malicious: bool = True) -> list[dict]:
    """Label every event in `events` and return the list.

    Scenarios have to be labelled to be scored: an unlabelled event reads as
    benign to an evaluator, so a scenario that forgets to label itself reports
    a recall of zero and looks like a detection failure rather than a missing
    label (issue #119).
    """
    for event in events:
        label(event, malicious=malicious, stage=stage, scenario=scenario)
    return events


@dataclass
class ScenarioResult:
    name: str
    description: str
    events: list[dict]
    attack_phases: list[str]

    @property
    def labels(self) -> list[dict]:
        """Ground truth per event, in the same order, for an evaluator.

        Emitted as a separate view rather than only inline so a harness can
        score a detector on the events and compare against this afterwards,
        instead of reading the answer out of the input it is scoring.
        """
        return [
            {"index": index, "id": event.get("id"), **event.get(GROUND_TRUTH_KEY, {})}
            for index, event in enumerate(self.events)
        ]

    @property
    def malicious_count(self) -> int:
        return sum(1 for e in self.events if e.get(GROUND_TRUTH_KEY, {}).get("malicious"))

    @property
    def benign_count(self) -> int:
        return len(self.events) - self.malicious_count


def scenario_apt_intrusion(net: EnterpriseNetwork, rng: random.Random) -> ScenarioResult:
    """Full APT lifecycle: recon → initial access → escalation → lateral → exfil."""
    now = datetime.now(timezone.utc)
    events = []

    # Phase 1: Brute force (initial access).
    events.extend(_mark(
        brute_force(net, rng, num_attempts=30, ts=now),
        scenario="apt-intrusion", stage="initial-access",
    ))
    now += timedelta(seconds=rng.randint(60, 300))

    # Phase 2: Successful login after brute force.
    target = net.random_host(HostRole.AUTH_SERVER)
    attacker = net.random_external(malicious=True)
    user = net.random_user()
    events.append(label(_base_alert(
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
    ), malicious=True, stage="initial-access", scenario="apt-intrusion",
       note="successful login with brute-forced credentials"))
    now += timedelta(seconds=rng.randint(30, 120))

    # Phase 3: Privilege escalation.
    events.extend(_mark(
        privilege_escalation(net, rng, ts=now),
        scenario="apt-intrusion", stage="privilege-escalation",
    ))
    now += timedelta(seconds=rng.randint(60, 300))

    # Phase 4: Lateral movement.
    events.extend(_mark(
        lateral_movement(net, rng, ts=now),
        scenario="apt-intrusion", stage="lateral-movement",
    ))
    now += timedelta(seconds=rng.randint(120, 600))

    # Phase 5: Data exfiltration.
    events.extend(_mark(
        data_exfiltration(net, rng, ts=now),
        scenario="apt-intrusion", stage="exfiltration",
    ))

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
    events.extend(_mark(
        malware_execution(net, rng, ts=now),
        scenario="ransomware", stage="execution",
    ))
    now += timedelta(seconds=rng.randint(10, 60))

    # Phase 2: C2 callback.
    events.append(label(
        suspicious_outbound(net, rng, ts=now),
        malicious=True, stage="command-and-control", scenario="ransomware",
    ))
    now += timedelta(seconds=rng.randint(30, 120))

    # Phase 3: Lateral spread via internal SMB.
    file_server = net.random_host(HostRole.FILE_SERVER)
    compromised = net.random_host(HostRole.WORKSTATION)
    for target in rng.sample(net.endpoints(), k=min(4, len(net.endpoints()))):
        events.append(label(_base_alert(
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
        ), malicious=True, stage="lateral-movement", scenario="ransomware"))
        now += timedelta(seconds=rng.randint(2, 10))

    # Phase 4: Mass file encryption indicator.
    events.append(label(_base_alert(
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
    ), malicious=True, stage="impact", scenario="ransomware"))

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
    events.append(label(_base_alert(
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
    ), malicious=True, stage="after-hours-access", scenario="insider-threat"))
    now += timedelta(minutes=rng.randint(5, 20))

    # Phase 2: Access to sensitive DB.
    db = net.random_host(HostRole.DB_SERVER)
    events.append(label(_base_alert(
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
    ), malicious=True, stage="collection", scenario="insider-threat"))
    now += timedelta(minutes=rng.randint(10, 30))

    # Phase 3: DNS exfiltration.
    events.extend(_mark(
        dns_tunneling(net, rng, ts=now),
        scenario="insider-threat", stage="exfiltration",
    ))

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
    events.append(label(_base_alert(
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
    ), malicious=True, stage="initial-access", scenario="supply-chain",
       note="trojanised package; indistinguishable from a routine update at this point"))
    now += timedelta(seconds=rng.randint(5, 30))

    # Phase 2: Post-install script triggers C2.
    events.append(label(_base_alert(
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
    ), malicious=True, stage="execution", scenario="supply-chain"))
    now += timedelta(seconds=rng.randint(30, 120))

    # Phase 3: Internal reconnaissance.
    targets = rng.sample(net.hosts, k=min(8, len(net.hosts)))
    for t in targets:
        events.append(label(_base_alert(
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
        ), malicious=True, stage="discovery", scenario="supply-chain"))
    return ScenarioResult(
        name="supply-chain",
        description="Supply-chain compromise: trojanised npm package, C2 beacon, internal recon",
        events=events,
        attack_phases=["initial-access", "execution", "discovery"],
    )



def scenario_phishing_credential_compromise(
    net: EnterpriseNetwork, rng: random.Random
) -> ScenarioResult:
    """Phishing -> credential harvest -> impossible travel -> lateral -> exfil.

    The chain the challenge asks for, and the one that chains naturally into
    lateral movement: a user clicks a link, their password is captured, and
    the attacker logs in as them from somewhere the user has never been.

    Benign lookalikes are mixed in deliberately. A detector that fires on
    "login from a new country" alone will flag the sales rep in Singapore, and
    one that fires on "email with a link" will flag the marketing newsletter.
    Those events are labelled benign, and an evaluation that never includes
    them cannot measure a false-alarm rate at all -- it can only report how
    often the system agrees with itself.
    """
    SCENARIO = "phishing-credential"
    now = datetime.now(timezone.utc)
    events: list[dict] = []

    victim = net.random_user(role_filter="employee")
    victim_host = net.random_host(HostRole.LAPTOP)
    mail_server = net.random_host(HostRole.MAIL_SERVER)
    attacker = net.random_external(malicious=True)
    phish_domain = f"sso-{victim.department.lower().replace(' ', '')}-verify.example"

    # ── Benign lookalike 1: a real marketing email, also with a link ────────
    events.append(label(_base_alert(
        host=mail_server,
        rule_id="87701", rule_level=3,
        rule_desc="Inbound email with external link delivered",
        data={"srcip": net.random_external(malicious=False).ip,
              "dstuser": victim.username, "url": "https://news.vendor.example/q4-webinar"},
        full_log=f"postfix: delivered to={victim.username} subject='Q4 product webinar'",
        decoder_name="postfix", location="/var/log/maillog", ts=now,
    ), malicious=False, stage="benign-lookalike", scenario=SCENARIO,
        note="legitimate newsletter; has an external link but no credential prompt"))
    now += timedelta(seconds=rng.randint(30, 180))

    # ── Stage 1: phishing email delivered, link opened ──────────────────────
    events.append(label(_base_alert(
        host=mail_server,
        rule_id="87702", rule_level=8,
        rule_desc=f"Inbound email from newly-registered domain delivered to {victim.username}",
        mitre_key="phishing_link",
        data={"srcip": attacker.ip, "dstuser": victim.username,
              "url": f"https://{phish_domain}/login"},
        full_log=(f"postfix: delivered to={victim.username} from=it-support@{phish_domain} "
                  f"subject='Action required: mailbox quota exceeded'"),
        decoder_name="postfix", location="/var/log/maillog", ts=now,
    ), malicious=True, stage="initial-access", scenario=SCENARIO))
    now += timedelta(seconds=rng.randint(60, 600))

    events.append(label(_base_alert(
        host=victim_host,
        rule_id="87703", rule_level=9,
        rule_desc=f"User browsed to a newly-registered credential-prompt domain: {phish_domain}",
        mitre_key="phishing_link",
        data={"srcip": victim_host.ip, "dstip": attacker.ip,
              "dstuser": victim.username, "url": f"https://{phish_domain}/login"},
        full_log=f'proxy: {victim.username} GET https://{phish_domain}/login 200 "Mozilla/5.0"',
        decoder_name="squid", location="/var/log/squid/access.log", ts=now,
    ), malicious=True, stage="initial-access", scenario=SCENARIO))
    now += timedelta(seconds=rng.randint(20, 120))

    # ── Stage 2: credentials posted to the attacker's page ──────────────────
    events.append(label(_base_alert(
        host=victim_host,
        rule_id="87704", rule_level=12,
        rule_desc=f"Credential submission to an untrusted host by {victim.username}",
        mitre_key="cred_harvest",
        data={"srcip": victim_host.ip, "dstip": attacker.ip, "dstuser": victim.username,
              "url": f"https://{phish_domain}/login"},
        full_log=f"proxy: {victim.username} POST https://{phish_domain}/login 302 len=184",
        decoder_name="squid", location="/var/log/squid/access.log", ts=now,
    ), malicious=True, stage="credential-access", scenario=SCENARIO))
    now += timedelta(minutes=rng.randint(4, 25))

    # ── Benign lookalike 2: a genuine trip, logging in from abroad ──────────
    traveller = net.random_user(role_filter="employee")
    auth_server = net.random_host(HostRole.AUTH_SERVER)
    events.append(label(_base_alert(
        host=auth_server,
        rule_id="5501", rule_level=3,
        rule_desc=f"Authentication success from a new country for {traveller.username}",
        data={"srcip": "203.0.113.200", "dstip": auth_server.ip, "dstuser": traveller.username,
              "geo_country": "SG"},
        full_log=f"sshd: Accepted publickey for {traveller.username} from 203.0.113.200",
        decoder_name="sshd", location="/var/log/auth.log", ts=now,
    ), malicious=False, stage="benign-lookalike", scenario=SCENARIO,
        note="approved travel; new geography but key-based auth and no preceding phish"))
    now += timedelta(seconds=rng.randint(60, 300))

    # ── Stage 3: attacker signs in as the victim, impossible travel ─────────
    events.append(label(_base_alert(
        host=auth_server,
        rule_id="5715", rule_level=10,
        rule_desc=(f"Impossible travel: {victim.username} authenticated from {attacker.ip} "
                   f"minutes after a session in the corporate network"),
        mitre_key="valid_accounts",
        data={"srcip": attacker.ip, "dstip": auth_server.ip, "dstuser": victim.username,
              "geo_country": "RU"},
        full_log=f"sshd: Accepted password for {victim.username} from {attacker.ip} port 52341",
        decoder_name="sshd", location="/var/log/auth.log", ts=now,
    ), malicious=True, stage="initial-access", scenario=SCENARIO))
    now += timedelta(minutes=rng.randint(1, 8))

    # ── Benign lookalike 3: a routine password reset ────────────────────────
    events.append(label(_base_alert(
        host=auth_server,
        rule_id="5503", rule_level=3,
        rule_desc=f"Password changed via self-service portal for {traveller.username}",
        data={"srcip": net.random_host(HostRole.WORKSTATION).ip,
              "dstuser": traveller.username},
        full_log=f"passwd: password changed for {traveller.username}",
        decoder_name="pam", location="/var/log/auth.log", ts=now,
    ), malicious=False, stage="benign-lookalike", scenario=SCENARIO,
        note="scheduled 90-day rotation; credential event with no attacker context"))
    now += timedelta(seconds=rng.randint(30, 200))

    # ── Stage 4: privilege use, then lateral movement to a file server ──────
    events.append(label(_base_alert(
        host=auth_server,
        rule_id="5402", rule_level=7,
        rule_desc=f"Privileged command executed by {victim.username} outside working hours",
        mitre_key="priv_escalation",
        data={"srcip": attacker.ip, "dstuser": victim.username},
        full_log=f"sudo: {victim.username} : TTY=pts/1 ; COMMAND=/usr/bin/net group \"Domain Admins\"",
        decoder_name="sudo", location="/var/log/auth.log", ts=now,
    ), malicious=True, stage="privilege-escalation", scenario=SCENARIO))
    now += timedelta(minutes=rng.randint(1, 10))

    file_server = net.random_host(HostRole.FILE_SERVER)
    events.append(label(_base_alert(
        host=file_server,
        rule_id="18152", rule_level=10,
        rule_desc=f"SMB session to {file_server.hostname} using {victim.username} from an unusual source",
        mitre_key="remote_smb",
        data={"srcip": attacker.ip, "dstip": file_server.ip, "dstuser": victim.username},
        full_log=f"smbd: session setup user={victim.username} client={attacker.ip} share=finance",
        decoder_name="smbd", location="/var/log/samba/log.smbd", ts=now,
    ), malicious=True, stage="lateral-movement", scenario=SCENARIO))
    now += timedelta(minutes=rng.randint(2, 15))

    # ── Stage 5: staging, then exfiltration to a known-bad endpoint ─────────
    events.append(label(_base_alert(
        host=file_server,
        rule_id="87705", rule_level=11,
        rule_desc="Large archive created in a temporary directory then removed",
        mitre_key="archive_staged",
        data={"srcip": attacker.ip, "dstuser": victim.username, "file": "/tmp/_fin_q4.zip"},
        full_log="auditd: zip -r /tmp/_fin_q4.zip /srv/finance/records ; rm /tmp/_fin_q4.zip",
        decoder_name="auditd", location="/var/log/audit/audit.log", ts=now,
    ), malicious=True, stage="collection", scenario=SCENARIO))
    now += timedelta(seconds=rng.randint(30, 240))

    events.extend(
        label(event, malicious=True, stage="exfiltration", scenario=SCENARIO)
        for event in data_exfiltration(net, rng, ts=now)
    )

    return ScenarioResult(
        name="phishing-credential",
        description=(
            "Phishing-led credential compromise: link delivered and opened, credentials "
            "harvested, impossible-travel login, privilege use, lateral movement to a file "
            "server, staging and exfiltration -- mixed with benign lookalikes"
        ),
        events=events,
        attack_phases=[
            "initial-access", "credential-access", "privilege-escalation",
            "lateral-movement", "collection", "exfiltration",
        ],
    )


# ── Registry ────────────────────────────────────────────────────────────────

SCENARIOS: dict[str, Callable[[EnterpriseNetwork, random.Random], ScenarioResult]] = {
    "apt-intrusion": scenario_apt_intrusion,
    "ransomware": scenario_ransomware,
    "insider-threat": scenario_insider_threat,
    "supply-chain": scenario_supply_chain,
    "phishing-credential": scenario_phishing_credential_compromise,
}
