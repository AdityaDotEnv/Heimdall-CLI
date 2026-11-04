"""Wazuh-compatible event templates.

Each generator function produces a dict that matches the Wazuh alerts.json
JSONL schema (the same schema AlertFileReader / WazuhClient._to_alert expects).
Events carry realistic Wazuh rule IDs, MITRE ATT&CK mappings, and syslog-style
raw log lines so Wazuh rules can fire against them when used in live mode.
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone
from typing import Any

from .network import EnterpriseNetwork, Host, HostRole, User

# ── MITRE ATT&CK reference tables ──────────────────────────────────────────

_MITRE = {
    "brute_force":      {"tactic": ["Credential Access"], "id": ["T1110"], "technique": ["Brute Force"]},
    "port_scan":        {"tactic": ["Discovery"], "id": ["T1046"], "technique": ["Network Service Scanning"]},
    "exfiltration":     {"tactic": ["Exfiltration"], "id": ["T1041"], "technique": ["Exfiltration Over C2 Channel"]},
    "malware":          {"tactic": ["Execution"], "id": ["T1204"], "technique": ["User Execution"]},
    "lateral_movement": {"tactic": ["Lateral Movement"], "id": ["T1021"], "technique": ["Remote Services"]},
    "priv_escalation":  {"tactic": ["Privilege Escalation"], "id": ["T1548"], "technique": ["Abuse Elevation Control"]},
    "policy_violation": {"tactic": ["Defense Evasion"], "id": ["T1562"], "technique": ["Impair Defenses"]},
    "dns_tunnel":       {"tactic": ["Command and Control"], "id": ["T1071.004"], "technique": ["DNS"]},
    "auth_success":     {"tactic": ["Initial Access"], "id": ["T1078"], "technique": ["Valid Accounts"]},
    # Phishing-led credential compromise (issue #118).
    "phishing_link":    {"tactic": ["Initial Access"], "id": ["T1566.002"], "technique": ["Spearphishing Link"]},
    "phishing_attach":  {"tactic": ["Initial Access"], "id": ["T1566.001"], "technique": ["Spearphishing Attachment"]},
    "cred_harvest":     {"tactic": ["Credential Access"], "id": ["T1056.003"], "technique": ["Web Portal Capture"]},
    "valid_accounts":   {"tactic": ["Defense Evasion"], "id": ["T1078"], "technique": ["Valid Accounts"]},
    "remote_smb":       {"tactic": ["Lateral Movement"], "id": ["T1021.002"], "technique": ["SMB/Windows Admin Shares"]},
    "archive_staged":   {"tactic": ["Collection"], "id": ["T1560.001"], "technique": ["Archive via Utility"]},
}


# ── Ground truth ────────────────────────────────────────────────────────────

#: Key carrying evaluation labels. Underscore-prefixed because it is *not*
#: part of the Wazuh alert schema -- a consumer reading these as SIEM fields
#: would be reading the answer sheet, which is exactly what an evaluation
#: harness must not do by accident.
GROUND_TRUTH_KEY = "_ground_truth"


def label(
    event: dict[str, Any],
    *,
    malicious: bool,
    stage: str,
    scenario: str,
    note: str = "",
) -> dict[str, Any]:
    """Attach an evaluation label to `event` and return it.

    `stage` is the attack stage for a malicious event, or the reason a benign
    one exists -- "benign-lookalike" marks the events that are *meant* to look
    suspicious and must not trigger containment. Scoring a detector against
    this set is how false alarms get measured rather than assumed.
    """
    event[GROUND_TRUTH_KEY] = {
        "malicious": malicious,
        "stage": stage,
        "scenario": scenario,
        **({"note": note} if note else {}),
    }
    return event


def strip_ground_truth(event: dict[str, Any]) -> dict[str, Any]:
    """A copy of `event` without its label, for feeding a detector fairly."""
    return {k: v for k, v in event.items() if k != GROUND_TRUTH_KEY}


def _base_alert(
    *,
    host: Host,
    rule_id: str,
    rule_level: int,
    rule_desc: str,
    mitre_key: str | None = None,
    data: dict[str, Any] | None = None,
    full_log: str = "",
    decoder_name: str = "json",
    location: str = "",
    ts: datetime | None = None,
) -> dict[str, Any]:
    """Build a base Wazuh-compatible alert dict."""
    mitre = _MITRE.get(mitre_key, {}) if mitre_key else {}
    now = ts or datetime.now(timezone.utc)
    return {
        "id": str(uuid.uuid4()),
        "timestamp": now.isoformat(),
        "rule": {
            "id": rule_id,
            "level": rule_level,
            "description": rule_desc,
            **({"mitre": mitre} if mitre else {}),
        },
        "agent": {
            "id": host.agent_id,
            "name": host.hostname,
        },
        "manager": {"name": "heimdall-sim-manager"},
        "data": data or {},
        "decoder": {"name": decoder_name},
        "location": location or f"/var/log/syslog",
        "full_log": full_log or rule_desc,
    }


# ══════════════════════════════════════════════════════════════════════════════
# BENIGN EVENT GENERATORS
# ══════════════════════════════════════════════════════════════════════════════


def auth_success(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    user = net.random_user()
    host = net.random_host()
    src_ip = net.random_host(HostRole.WORKSTATION).ip if rng.random() < 0.8 else net.random_external().ip
    return _base_alert(
        host=host,
        rule_id="5501",
        rule_level=3,
        rule_desc=f"User authentication success: {user.username}",
        mitre_key="auth_success",
        data={"srcip": src_ip, "dstip": host.ip, "dstuser": user.username},
        full_log=f"sshd[{rng.randint(1000, 65000)}]: Accepted publickey for {user.username} from {src_ip} port {rng.randint(1024, 65535)}",
        decoder_name="sshd",
        location="/var/log/auth.log",
        ts=ts,
    )


def dns_query(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    host = net.random_host()
    dns_server = net.random_host(HostRole.DNS_SERVER)
    domains = [
        "internal.corp.local", "mail.corp.local", "git.corp.local",
        "wiki.corp.local", "jira.corp.local", "vpn.corp.local",
        "google.com", "github.com", "npmjs.org", "pypi.org",
        "login.microsoftonline.com", "api.slack.com",
    ]
    domain = rng.choice(domains)
    qtype = rng.choice(["A", "AAAA", "MX", "CNAME"])
    return _base_alert(
        host=dns_server,
        rule_id="15101",
        rule_level=0,
        rule_desc=f"DNS query: {qtype} {domain}",
        data={"srcip": host.ip, "dstip": dns_server.ip, "query": domain, "type": qtype},
        full_log=f"named[{rng.randint(1000, 9999)}]: client {host.ip}#{rng.randint(1024, 65535)}: query: {domain} IN {qtype}",
        decoder_name="named",
        location="/var/log/named/queries.log",
        ts=ts,
    )


def http_request(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    host = net.random_host()
    web_server = net.random_host(HostRole.WEB_SERVER)
    paths = ["/", "/api/v1/status", "/dashboard", "/login", "/assets/main.js", "/health", "/api/v1/users"]
    methods = ["GET", "GET", "GET", "POST", "GET"]
    status_codes = [200, 200, 200, 200, 301, 304, 404]
    path = rng.choice(paths)
    method = rng.choice(methods)
    status = rng.choice(status_codes)
    return _base_alert(
        host=web_server,
        rule_id="31101",
        rule_level=0,
        rule_desc=f"HTTP {method} {path} -> {status}",
        data={"srcip": host.ip, "dstip": web_server.ip, "method": method, "url": path, "status": str(status)},
        full_log=f'{host.ip} - - [{datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {status} {rng.randint(200, 50000)}',
        decoder_name="web-accesslog",
        location="/var/log/nginx/access.log",
        ts=ts,
    )


def file_access(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    user = net.random_user()
    file_server = net.random_host(HostRole.FILE_SERVER)
    files = [
        "/shared/docs/quarterly_report.xlsx",
        "/shared/engineering/design_spec.pdf",
        "/shared/hr/policies/acceptable_use.docx",
        "/home/{user}/project/README.md",
        "/shared/marketing/campaign_assets.zip",
    ]
    ops = ["read", "write", "open"]
    fpath = rng.choice(files).format(user=user.username)
    op = rng.choice(ops)
    return _base_alert(
        host=file_server,
        rule_id="550",
        rule_level=0,
        rule_desc=f"File {op}: {fpath} by {user.username}",
        data={"dstuser": user.username, "filename": fpath, "operation": op},
        full_log=f"audit[{rng.randint(1000, 9999)}]: op={op} user={user.username} file={fpath}",
        decoder_name="audit",
        location="/var/log/audit/audit.log",
        ts=ts,
    )


def scheduled_task(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    svc_user = net.random_user("service-account")
    host = net.random_host()
    tasks = [
        ("backup-daily", "/usr/local/bin/backup.sh"),
        ("log-rotate", "/usr/sbin/logrotate /etc/logrotate.conf"),
        ("cert-renew", "/usr/bin/certbot renew"),
        ("metrics-collect", "/opt/monitoring/collect.py"),
        ("apt-update", "/usr/bin/apt-get update"),
    ]
    task_name, cmd = rng.choice(tasks)
    return _base_alert(
        host=host,
        rule_id="502",
        rule_level=0,
        rule_desc=f"Scheduled task executed: {task_name}",
        data={"dstuser": svc_user.username, "command": cmd, "task": task_name},
        full_log=f"CRON[{rng.randint(1000, 9999)}]: ({svc_user.username}) CMD ({cmd})",
        decoder_name="cron",
        location="/var/log/cron",
        ts=ts,
    )


def network_connection(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    host = net.random_host()
    ext = net.random_external(malicious=False)
    ports = [80, 443, 443, 443, 8080, 8443, 53]
    port = rng.choice(ports)
    return _base_alert(
        host=host,
        rule_id="5901",
        rule_level=0,
        rule_desc=f"Outbound connection to {ext.domain}:{port}",
        data={"srcip": host.ip, "dstip": ext.ip, "dstport": str(port), "protocol": "TCP"},
        full_log=f"firewall: ACCEPT IN= OUT=eth0 SRC={host.ip} DST={ext.ip} PROTO=TCP DPT={port}",
        decoder_name="iptables",
        location="/var/log/firewall.log",
        ts=ts,
    )


def service_start_stop(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    host = net.random_host()
    services = ["nginx", "postgresql", "sshd", "crond", "named", "docker"]
    action = rng.choice(["started", "stopped", "restarted"])
    svc = rng.choice(services)
    return _base_alert(
        host=host,
        rule_id="5100",
        rule_level=0,
        rule_desc=f"Service {svc} {action}",
        data={"service": svc, "action": action},
        full_log=f"systemd[1]: {action.capitalize()} {svc}.service.",
        decoder_name="systemd",
        location="/var/log/syslog",
        ts=ts,
    )


# ══════════════════════════════════════════════════════════════════════════════
# MALICIOUS EVENT GENERATORS
# ══════════════════════════════════════════════════════════════════════════════


def brute_force(
    net: EnterpriseNetwork, rng: random.Random,
    num_attempts: int = 25, ts: datetime | None = None,
) -> list[dict]:
    """Generate a burst of failed auth attempts from one source."""
    src_ext = net.random_external(malicious=True)
    target_host = net.random_host(HostRole.AUTH_SERVER)
    target_user = net.random_user()
    events = []
    for i in range(num_attempts):
        events.append(_base_alert(
            host=target_host,
            rule_id="5503",
            rule_level=10 if i < num_attempts - 1 else 12,
            rule_desc=f"Multiple authentication failures from {src_ext.ip}" if i > 4 else f"Authentication failure: {target_user.username}",
            mitre_key="brute_force",
            data={
                "srcip": src_ext.ip,
                "dstip": target_host.ip,
                "dstuser": target_user.username,
                "attempt": str(i + 1),
            },
            full_log=f"sshd[{rng.randint(1000, 65000)}]: Failed password for {target_user.username} from {src_ext.ip} port {rng.randint(1024, 65535)} ssh2",
            decoder_name="sshd",
            location="/var/log/auth.log",
            ts=ts,
        ))
    return events


def port_scan(
    net: EnterpriseNetwork, rng: random.Random,
    num_ports: int = 50, ts: datetime | None = None,
) -> list[dict]:
    """Simulate a port scan across several hosts from one source."""
    scanner = net.random_external(malicious=True)
    targets = rng.sample(net.hosts, k=min(5, len(net.hosts)))
    common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
                    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
    events = []
    for _ in range(num_ports):
        target = rng.choice(targets)
        port = rng.choice(common_ports)
        events.append(_base_alert(
            host=target,
            rule_id="5711",
            rule_level=8,
            rule_desc=f"Port scan detected from {scanner.ip}",
            mitre_key="port_scan",
            data={"srcip": scanner.ip, "dstip": target.ip, "dstport": str(port), "protocol": "TCP"},
            full_log=f"firewall: DROP IN=eth0 SRC={scanner.ip} DST={target.ip} PROTO=TCP DPT={port} SPT={rng.randint(1024, 65535)}",
            decoder_name="iptables",
            location="/var/log/firewall.log",
            ts=ts,
        ))
    return events


def suspicious_outbound(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    """Single connection to a known-malicious external IP."""
    host = net.random_host(HostRole.WORKSTATION)
    c2 = net.random_external(malicious=True)
    port = rng.choice([443, 8443, 4444, 9999])
    return _base_alert(
        host=host,
        rule_id="5712",
        rule_level=10,
        rule_desc=f"Outbound connection to known malicious IP: {c2.ip} ({c2.label})",
        mitre_key="exfiltration",
        data={"srcip": host.ip, "dstip": c2.ip, "dstport": str(port), "protocol": "TCP",
              "threat_label": c2.label, "domain": c2.domain},
        full_log=f"firewall: ACCEPT OUT SRC={host.ip} DST={c2.ip} DPT={port} PROTO=TCP",
        decoder_name="iptables",
        location="/var/log/firewall.log",
        ts=ts,
    )


def data_exfiltration(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> list[dict]:
    """Simulate large outbound data transfer to suspicious destination."""
    host = net.random_host(HostRole.WORKSTATION)
    drop = net.random_external(malicious=True)
    events = []
    total_mb = rng.randint(500, 5000)
    chunk_count = rng.randint(5, 20)
    for i in range(chunk_count):
        chunk_mb = total_mb // chunk_count
        events.append(_base_alert(
            host=host,
            rule_id="5720",
            rule_level=12 if i == chunk_count - 1 else 9,
            rule_desc=f"Large outbound data transfer to {drop.ip}: ~{chunk_mb}MB (chunk {i+1}/{chunk_count})",
            mitre_key="exfiltration",
            data={
                "srcip": host.ip, "dstip": drop.ip,
                "bytes_out": str(chunk_mb * 1024 * 1024),
                "chunk": str(i + 1), "total_chunks": str(chunk_count),
                "domain": drop.domain,
            },
            full_log=f"netflow: {host.ip} -> {drop.ip}:{443} bytes={chunk_mb * 1024 * 1024} proto=TCP",
            decoder_name="netflow",
            location="/var/log/netflow.log",
            ts=ts,
        ))
    return events


def malware_execution(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> list[dict]:
    """Simulate malware download + execution + persistence indicators."""
    host = net.random_host(HostRole.WORKSTATION)
    user = net.random_user()
    c2 = net.random_external(malicious=True)
    malware_names = ["update_helper.exe", "svchost_x86.dll", "chrome_update.bat", "fontdrvhost.scr"]
    mal_name = rng.choice(malware_names)
    events = []

    # Download
    events.append(_base_alert(
        host=host,
        rule_id="5730",
        rule_level=10,
        rule_desc=f"Suspicious file downloaded: {mal_name} from {c2.domain}",
        mitre_key="malware",
        data={"srcip": host.ip, "dstip": c2.ip, "dstuser": user.username,
              "filename": mal_name, "domain": c2.domain},
        full_log=f"sysmon: FileCreate | User={user.username} | File=C:\\Users\\{user.username}\\Downloads\\{mal_name} | Source={c2.domain}",
        decoder_name="sysmon",
        location="EventChannel",
        ts=ts,
    ))

    # Execution
    events.append(_base_alert(
        host=host,
        rule_id="5731",
        rule_level=12,
        rule_desc=f"Suspicious process execution: {mal_name} by {user.username}",
        mitre_key="malware",
        data={"dstuser": user.username, "filename": mal_name,
              "parent_process": "explorer.exe", "pid": str(rng.randint(1000, 65000))},
        full_log=f"sysmon: ProcessCreate | User={user.username} | Image=C:\\Users\\{user.username}\\Downloads\\{mal_name} | ParentImage=C:\\Windows\\explorer.exe",
        decoder_name="sysmon",
        location="EventChannel",
        ts=ts,
    ))

    # Persistence
    events.append(_base_alert(
        host=host,
        rule_id="5732",
        rule_level=12,
        rule_desc=f"Registry persistence mechanism created by {mal_name}",
        mitre_key="malware",
        data={"dstuser": user.username, "filename": mal_name,
              "registry_key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        full_log=f"sysmon: RegistryValueSet | User={user.username} | TargetObject=HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{mal_name}",
        decoder_name="sysmon",
        location="EventChannel",
        ts=ts,
    ))

    return events


def privilege_escalation(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> list[dict]:
    """Simulate priv-esc via sudo abuse or token manipulation."""
    user = net.random_user("employee")
    host = net.random_host()
    events = []

    # Sudo attempt
    events.append(_base_alert(
        host=host,
        rule_id="5401",
        rule_level=9,
        rule_desc=f"Sudo privilege escalation attempt by {user.username}",
        mitre_key="priv_escalation",
        data={"srcip": host.ip, "dstuser": user.username, "command": "/bin/bash"},
        full_log=f"sudo: {user.username} : TTY=pts/0 ; PWD=/home/{user.username} ; USER=root ; COMMAND=/bin/bash",
        decoder_name="sudo",
        location="/var/log/auth.log",
        ts=ts,
    ))

    # Successful escalation
    events.append(_base_alert(
        host=host,
        rule_id="5402",
        rule_level=12,
        rule_desc=f"User {user.username} escalated to root",
        mitre_key="priv_escalation",
        data={"dstuser": "root", "srcuser": user.username},
        full_log=f"su[{rng.randint(1000, 65000)}]: Successful su for root by {user.username}",
        decoder_name="su",
        location="/var/log/auth.log",
        ts=ts,
    ))

    return events


def lateral_movement(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> list[dict]:
    """Simulate SSH lateral movement across internal hosts."""
    user = net.random_user()
    src = net.random_host(HostRole.WORKSTATION)
    targets = rng.sample(net.servers(), k=min(3, len(net.servers())))
    events = []
    for target in targets:
        events.append(_base_alert(
            host=target,
            rule_id="5715",
            rule_level=9,
            rule_desc=f"Lateral movement: {user.username} SSH from {src.hostname} to {target.hostname}",
            mitre_key="lateral_movement",
            data={"srcip": src.ip, "dstip": target.ip, "dstuser": user.username},
            full_log=f"sshd[{rng.randint(1000, 65000)}]: Accepted publickey for {user.username} from {src.ip} port {rng.randint(1024, 65535)}",
            decoder_name="sshd",
            location="/var/log/auth.log",
            ts=ts,
        ))
    return events


def policy_violation(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> dict:
    """Simulate a policy violation (e.g. unauthorised software, USB, clear-text creds)."""
    user = net.random_user()
    host = net.random_host()
    violations = [
        ("Unauthorised application installed: wireshark", "5801"),
        ("USB mass storage device connected", "5802"),
        ("Clear-text credentials detected in outbound traffic", "5803"),
        ("Attempted access to restricted network segment", "5804"),
        ("After-hours privileged access", "5805"),
    ]
    desc, rule_id = rng.choice(violations)
    return _base_alert(
        host=host,
        rule_id=rule_id,
        rule_level=7,
        rule_desc=f"{desc} by {user.username}",
        mitre_key="policy_violation",
        data={"dstuser": user.username, "violation": desc},
        full_log=f"policy-engine: violation user={user.username} host={host.hostname} desc=\"{desc}\"",
        decoder_name="policy",
        location="/var/log/policy.log",
        ts=ts,
    )


def dns_tunneling(net: EnterpriseNetwork, rng: random.Random, ts: datetime | None = None) -> list[dict]:
    """Simulate DNS tunneling via high-entropy subdomain queries."""
    host = net.random_host(HostRole.WORKSTATION)
    dns_server = net.random_host(HostRole.DNS_SERVER)
    c2_domain = "tunnel.evil.example"
    events = []
    for _ in range(rng.randint(15, 40)):
        # High-entropy base32-like subdomain.
        encoded = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=rng.randint(30, 60)))
        fqdn = f"{encoded}.{c2_domain}"
        events.append(_base_alert(
            host=dns_server,
            rule_id="5740",
            rule_level=10,
            rule_desc=f"Potential DNS tunneling: high-entropy query to {c2_domain}",
            mitre_key="dns_tunnel",
            data={"srcip": host.ip, "dstip": dns_server.ip, "query": fqdn, "type": "TXT"},
            full_log=f"named[{rng.randint(1000, 9999)}]: client {host.ip}#{rng.randint(1024, 65535)}: query: {fqdn} IN TXT",
            decoder_name="named",
            location="/var/log/named/queries.log",
            ts=ts,
        ))
    return events


# ── Aggregate lookup tables ─────────────────────────────────────────────────

BENIGN_GENERATORS = [
    auth_success,
    dns_query,
    http_request,
    file_access,
    scheduled_task,
    network_connection,
    service_start_stop,
]

# Each returns either dict or list[dict].
MALICIOUS_GENERATORS = [
    brute_force,
    port_scan,
    suspicious_outbound,
    data_exfiltration,
    malware_execution,
    privilege_escalation,
    lateral_movement,
    policy_violation,
    dns_tunneling,
]
