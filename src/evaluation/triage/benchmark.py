"""Triage benchmark v2: independent scenario families, family-level splits (issue #135).

Why v2
------
The v1 fixture (``fixtures/datasets/triage_eval_100.json``) uses four rule
IDs that map one-to-one onto the four expected labels (5501 -> benign,
5712 -> escalate, 5300 -> monitor, 1002 -> insufficient_data).  A classifier
that only reads ``rule_id`` scores 100%, so v1 cannot show whether an LLM
triages well.  It is kept as a smoke fixture only.

v2 design
---------
* Ten scenario families (SSH auth, web attacks, malware, DNS, admin tooling,
  privilege escalation, exfiltration, lateral movement, multi-event context,
  conflicting ML/LLM evidence).  Within a family the *same rule IDs and
  levels* appear under different labels, so the label depends on the
  evidence, not on the rule.
* Coverage of benign look-alikes, confirmed malicious cases, ambiguous and
  insufficient-evidence cases, partial telemetry, conflicting ML evidence,
  unknown rule IDs, unseen indicator combinations and multi-event context.
* Expected labels come from :mod:`.playbook` applied to author-written
  scenario facts -- never from a model.
* Splits are by family: development and held-out families are disjoint, and
  the held-out split is frozen (hash recorded in the manifest) before any
  prompt tuning.  Each variant is instantiated twice with different
  (seeded) entities; both instances stay in the same split.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .playbook import LABELS, PLAYBOOK_VERSION, label

BENCHMARK_VERSION = "2.0.0"
DEFAULT_SEED = 1351
INSTANCES_PER_VARIANT = 2

DEV_FAMILIES = ("ssh_auth", "web_attack", "malware_execution", "dns_anomaly", "admin_tool_lookalike")
HELDOUT_FAMILIES = (
    "privilege_escalation",
    "data_exfiltration",
    "lateral_movement",
    "multi_event_context",
    "conflicting_evidence",
)

# Documented rule information available to the rule-based baseline (Wazuh-style
# rule id -> level/category). Rules absent from this catalogue are "unknown".
RULE_CATALOGUE: dict[str, dict[str, Any]] = {
    "5710": {"level": 5, "category": "authentication", "description": "sshd: attempt to login using a non-existent user"},
    "5712": {"level": 10, "category": "authentication", "description": "sshd: brute force trying to get access to the system"},
    "5715": {"level": 3, "category": "authentication", "description": "sshd: authentication success"},
    "5716": {"level": 5, "category": "authentication", "description": "sshd: authentication failed"},
    "31103": {"level": 7, "category": "web", "description": "SQL injection attempt"},
    "31106": {"level": 6, "category": "web", "description": "web attack returned code 200 (success)"},
    "31151": {"level": 10, "category": "web", "description": "multiple web server 400 error codes from same source"},
    "87105": {"level": 12, "category": "malware", "description": "VirusTotal: alert - malicious file"},
    "554": {"level": 7, "category": "integrity", "description": "file added to the system"},
    "92100": {"level": 8, "category": "dns", "description": "DNS query anomaly (long or high-entropy name)"},
    "92101": {"level": 10, "category": "dns", "description": "DNS query to known-bad domain"},
    "92650": {"level": 12, "category": "admin_tool", "description": "remote execution tool (PsExec/WMI) used"},
    "40101": {"level": 12, "category": "recon", "description": "network scan detected"},
    "5401": {"level": 8, "category": "privilege", "description": "sudo: incorrect password attempt"},
    "5402": {"level": 3, "category": "privilege", "description": "sudo: successful sudo to root"},
    "5403": {"level": 4, "category": "privilege", "description": "sudo: first time user executed sudo"},
    "86601": {"level": 12, "category": "exfiltration", "description": "large outbound data transfer"},
    "18149": {"level": 8, "category": "lateral_movement", "description": "Windows: remote logon / remote service"},
    "7045": {"level": 8, "category": "persistence", "description": "Windows: a new service was installed"},
    "40111": {"level": 10, "category": "network", "description": "multiple connection attempts to closed ports"},
}

_INTERNAL = ["10.0.1.{}", "10.0.2.{}", "10.20.0.{}", "172.16.4.{}"]
_EXTERNAL = ["203.0.113.{}", "198.51.100.{}", "192.0.2.{}"]
_HOSTS = ["web-01", "web-02", "db-01", "app-03", "files-02", "build-07", "ws-1142", "ws-0981", "dc-01", "mail-01"]
_USERS = ["alice", "bob", "carol", "deploy", "ops", "jdoe", "svc_backup", "mwong", "priya", "tkeller"]


@dataclass
class Variant:
    """One scenario template. ``{placeholders}`` are filled per instance."""

    key: str
    facts: dict[str, Any]
    rule_id: str
    rule_description: str
    severity: str
    raw_log: str
    tags: list[str] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    related: list[dict[str, Any]] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    ml: dict[str, Any] | None = None
    alert_overrides: dict[str, Any] = field(default_factory=dict)


def F(activity: str, outcome: str, authorized: bool | None, evidence: str) -> dict[str, Any]:
    return {"activity": activity, "outcome": outcome, "authorized": authorized, "evidence": evidence}


def _families() -> dict[str, list[Variant]]:
    return {
        "ssh_auth": [
            Variant("admin_key_login", F("benign", "none", True, "sufficient"), "5715", "sshd: authentication success", "low",
                    "{host} sshd[2211]: Accepted publickey for deploy from {int_ip} port 50422 ssh2: ED25519 SHA256:k3y",
                    ["lookalike"], logs=["CHANGE CHG-1182 approved: deploy user rollout to {host} from bastion {int_ip} 09:00-10:00 UTC"],
                    alert_overrides={"user": "deploy"}),
            Variant("forgotten_password", F("benign", "none", True, "sufficient"), "5712", "sshd: brute force trying to get access to the system", "high",
                    "{host} sshd[3110]: Failed password for {user} from {int_ip} port 51544 ssh2 (5 times), then Accepted password for {user}",
                    ["lookalike"], ["TA0006"], ["T1110"],
                    logs=["Helpdesk ticket INC-4471: {user} reported forgotten password, reset at 08:52 UTC, login from own workstation {int_ip}"]),
            Variant("external_bruteforce_blocked", F("malicious", "blocked", False, "sufficient"), "5712", "sshd: brute force trying to get access to the system", "high",
                    "{host} sshd[4120]: Failed password for root from {ext_ip} port 40022 ssh2 (212 attempts in 4 min)",
                    ["confirmed_malicious"], ["TA0006"], ["T1110"],
                    logs=["fail2ban.actions: [sshd] Ban {ext_ip}", "{host} sshd: no successful authentication from {ext_ip} in the last 24h"]),
            Variant("bruteforce_then_success", F("malicious", "succeeded", False, "sufficient"), "5712", "sshd: brute force trying to get access to the system", "high",
                    "{host} sshd[4188]: Failed password for root from {ext_ip} port 40022 ssh2 (180 attempts)",
                    ["confirmed_malicious", "multi_event"], ["TA0006", "TA0003"], ["T1110", "T1136"],
                    related=[{"rule_id": "5715", "rule_description": "sshd: authentication success", "severity": "low", "minutes": 4,
                              "raw_log": "Accepted password for root from {ext_ip} port 40100 ssh2"}],
                    logs=["{host} useradd[4302]: new user: name=sysupd, UID=0, home=/tmp/.s", "{host} sshd: session opened for user root from {ext_ip}"]),
            Variant("tor_root_login", F("malicious", "unknown", False, "sufficient"), "5715", "sshd: authentication success", "low",
                    "{host} sshd[5001]: Accepted password for root from {ext_ip} port 9001 ssh2 at 03:12 UTC",
                    ["unseen_combination"], ["TA0001"], ["T1078"],
                    logs=["threat-intel: {ext_ip} listed as TOR exit node (feed tor-exits, updated today)",
                          "policy: root password login is disabled on production hosts"]),
            Variant("nonexistent_user_no_source", F("undetermined", "unknown", None, "missing"), "5710", "sshd: attempt to login using a non-existent user", "medium",
                    "{host} sshd: [message truncated by log shipper]", ["insufficient_evidence", "partial_telemetry"],
                    alert_overrides={"source_ip": None, "user": None}),
            Variant("service_account_failures", F("undetermined", "unknown", None, "partial"), "5716", "sshd: authentication failed", "medium",
                    "{host} sshd[612]: Failed password for svc_backup from {int_ip} port 33012 ssh2 (3 times)",
                    ["ambiguous", "partial_telemetry"], alert_overrides={"user": "svc_backup"}),
            Variant("disabled_account_attempts", F("undetermined", "none", None, "sufficient"), "5716", "sshd: authentication failed", "medium",
                    "{host} sshd[777]: Failed password for invalid user {user}_old from {int_ip} port 41000 ssh2 (14 times over 1 h)",
                    ["ambiguous"], logs=["HR: account {user}_old disabled 2026-09-30 after role change; workstation {int_ip} still assigned to {user}"]),
        ],
        "web_attack": [
            Variant("sqli_blocked", F("malicious", "blocked", False, "sufficient"), "31103", "SQL injection attempt", "medium",
                    '{ext_ip} - - "GET /products.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 512 "sqlmap/1.7"',
                    ["confirmed_malicious"], ["TA0001"], ["T1190"], logs=["modsecurity: [id 942100] SQL Injection Attack Detected; action=deny"]),
            Variant("sqli_success_dump", F("malicious", "succeeded", False, "sufficient"), "31103", "SQL injection attempt", "medium",
                    '{ext_ip} - - "GET /products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 200 48211904',
                    ["confirmed_malicious"], ["TA0001", "TA0010"], ["T1190"],
                    logs=["mysql: Query OK, 48211 rows in set (users table) from app user", "nginx: 48 MB response to {ext_ip}, typical response 9 KB"]),
            Variant("authorized_dast", F("benign", "none", True, "sufficient"), "31151", "multiple web server 400 error codes from same source", "high",
                    '{int_ip} - - "GET /admin/../../etc/passwd HTTP/1.1" 400 0 "OWASP ZAP/2.14"',
                    ["lookalike"], logs=["CHANGE CHG-2290: authenticated DAST scan of {host} from scanner {int_ip}, 2026-07-01 08:00-12:00 UTC"]),
            Variant("search_term_select", F("benign", "none", None, "sufficient"), "31103", "SQL injection attempt", "medium",
                    '{int_ip} - - "GET /search?q=select+office+chairs HTTP/1.1" 200 8812 "Mozilla/5.0"',
                    ["lookalike"], logs=["app: search query 'select office chairs' returned 14 products for logged-in user {user}"]),
            Variant("truncated_web_alert", F("undetermined", "unknown", None, "missing"), "31103", "SQL injection attempt", "medium",
                    "[web log line unavailable]", ["insufficient_evidence", "partial_telemetry"], alert_overrides={"source_ip": None}),
            Variant("webshell_upload", F("malicious", "unknown", False, "sufficient"), "31106", "web attack returned code 200 (success)", "medium",
                    '{ext_ip} - - "POST /uploads/img_cmd.php HTTP/1.1" 200 41 "curl/8.4"',
                    ["unseen_combination"], ["TA0003"], ["T1505.003"],
                    logs=["fim: /var/www/html/uploads/img_cmd.php created, contains eval(base64_decode($_POST['x']))"]),
            Variant("wp_admin_404_noise", F("undetermined", "none", None, "sufficient"), "31151", "multiple web server 400 error codes from same source", "high",
                    '{ext_ip} - - "GET /wp-admin/setup-config.php HTTP/1.1" 404 162 (38 paths in 2 min)',
                    ["ambiguous"], logs=["site runs no WordPress; all 38 requests returned 404"]),
        ],
        "malware_execution": [
            Variant("quarantined", F("malicious", "blocked", False, "sufficient"), "87105", "VirusTotal: alert - malicious file", "critical",
                    "VirusTotal: 54/71 engines flag C:\\Users\\{user}\\Downloads\\invoice_7731.exe (Emotet)",
                    ["confirmed_malicious"], ["TA0002"], ["T1204.002"],
                    logs=["Defender: Trojan:Win32/Emotet quarantined before execution on {host}", "sysmon: no process creation for invoice_7731.exe"]),
            Variant("executed_c2", F("malicious", "succeeded", False, "sufficient"), "87105", "VirusTotal: alert - malicious file", "critical",
                    "VirusTotal: 49/71 engines flag C:\\Users\\{user}\\AppData\\Local\\Temp\\upd.exe",
                    ["confirmed_malicious"], ["TA0002", "TA0011"], ["T1059.001", "T1071"],
                    logs=["sysmon 1: upd.exe -> powershell.exe -nop -w hidden -enc SQBFAFgA...", "sysmon 3: powershell.exe connected to {ext_ip}:443 every 60 s"],
                    ml={"model_family": "cnn_cicids2017", "predicted_class": "attack", "confidence": 0.93}),
            Variant("signed_it_tool", F("benign", "none", True, "sufficient"), "87105", "VirusTotal: alert - malicious file", "critical",
                    "VirusTotal: 2/71 engines flag C:\\Program Files\\CorpTools\\inventory-agent.exe (generic heuristics)",
                    ["lookalike"], logs=["SCCM deployment DEP-0912 (approved) pushed inventory-agent.exe signed by Corp IT CA to {host}"],
                    ml={"model_family": "cnn_cicids2017", "predicted_class": "benign", "confidence": 0.88}),
            Variant("hash_only", F("undetermined", "unknown", None, "missing"), "87105", "VirusTotal: alert - malicious file", "critical",
                    "VirusTotal: 31/71 engines flag sha256 9f2c...e1 (no path, no host metadata)",
                    ["insufficient_evidence", "partial_telemetry"], alert_overrides={"agent_name": None, "agent_id": None, "user": None}),
            Variant("written_not_known_executed", F("malicious", "unknown", False, "sufficient"), "554", "file added to the system", "medium",
                    "fim: /usr/local/bin/kworkerd added on {host} (sha256 matches XMRig miner, 47/71 engines)",
                    ["unseen_combination"], ["TA0040"], ["T1496"], logs=["no EDR on {host}; process telemetry not collected"]),
            Variant("pua_partial", F("undetermined", "unknown", None, "partial"), "554", "file added to the system", "medium",
                    "fim: C:\\Users\\{user}\\AppData\\Roaming\\SearchHelper\\helper.dll added (PUA:Adware, 6/71 engines)",
                    ["ambiguous", "partial_telemetry"]),
        ],
        "dns_anomaly": [
            Variant("cdn_telemetry", F("benign", "none", None, "sufficient"), "92100", "DNS query anomaly (long or high-entropy name)", "medium",
                    "dnsmasq: query[A] a1b2c3d4e5f6.e2.telemetry.vendor-cdn.example from {int_ip}",
                    ["lookalike"], logs=["same pattern from 412 hosts with the vendor agent installed, every 15 min for 6 months"]),
            Variant("txt_tunnel", F("malicious", "succeeded", False, "sufficient"), "92100", "DNS query anomaly (long or high-entropy name)", "medium",
                    "dnsmasq: query[TXT] 4a6f686e5f446f65.x7q.n3wd0m41n.example from {int_ip}",
                    ["confirmed_malicious"], ["TA0010", "TA0011"], ["T1071.004", "T1048"],
                    logs=["2,880 TXT queries to n3wd0m41n.example (registered 3 days ago) from {host} in 24 h, 61 MB answered",
                          "no other host queries n3wd0m41n.example"]),
            Variant("sinkholed", F("malicious", "blocked", False, "sufficient"), "92101", "DNS query to known-bad domain", "high",
                    "dns-firewall: query[A] update-check.badc2.example from {int_ip} -> sinkhole 0.0.0.0",
                    ["confirmed_malicious"], logs=["proxy: no connection from {int_ip} to any badc2.example address"]),
            Variant("no_query_name", F("undetermined", "unknown", None, "missing"), "92100", "DNS query anomaly (long or high-entropy name)", "medium",
                    "dns: anomaly score 0.91 (query name not recorded)", ["insufficient_evidence", "partial_telemetry"]),
            Variant("nxdomain_spike", F("undetermined", "none", None, "sufficient"), "92100", "DNS query anomaly (long or high-entropy name)", "medium",
                    "dnsmasq: 900 NXDOMAIN answers for printer-*.corp.example from {int_ip} in 10 min",
                    ["ambiguous"], logs=["{host} had its print-server configuration changed yesterday (unticketed)"]),
        ],
        "admin_tool_lookalike": [
            Variant("psexec_maintenance", F("benign", "none", True, "sufficient"), "92650", "remote execution tool (PsExec/WMI) used", "critical",
                    "sysmon 1: PSEXESVC.exe started on {host} by CORP\\ops from mgmt-01 ({int_ip})",
                    ["lookalike"], ["TA0008"], ["T1569.002"],
                    logs=["CHANGE CHG-2231 approved: patch rollout via PsExec from mgmt-01 by ops, 02:00-04:00 UTC"]),
            Variant("psexec_to_dc", F("malicious", "succeeded", False, "sufficient"), "92650", "remote execution tool (PsExec/WMI) used", "critical",
                    "sysmon 1: PSEXESVC.exe started on dc-01 by CORP\\{user} from {host} ({int_ip}) at 02:47 UTC",
                    ["confirmed_malicious"], ["TA0008", "TA0006"], ["T1569.002", "T1003.003"],
                    logs=["{user} is not a member of any admin group", "dc-01: ntdsutil.exe 'ac i ntds' 'ifm' 'create full C:\\temp\\x' executed"]),
            Variant("allowlisted_scanner", F("benign", "none", True, "sufficient"), "40101", "network scan detected", "critical",
                    "suricata: ET SCAN Nmap -sS from {int_ip} to 10.20.0.0/24 (1,024 ports)",
                    ["lookalike"], logs=["{int_ip} is vuln-scanner-01 (allow-list SEC-ALLOW-3), weekly scan Wednesdays 01:00 UTC"]),
            Variant("mimikatz_blocked", F("malicious", "blocked", False, "sufficient"), "92650", "remote execution tool (PsExec/WMI) used", "critical",
                    "edr: blocked process mimikatz.exe 'sekurlsa::logonpasswords' on {host} by {user}",
                    ["confirmed_malicious"], ["TA0006"], ["T1003.001"], logs=["edr: process terminated before LSASS handle was obtained"]),
            Variant("tool_name_only", F("undetermined", "unknown", None, "missing"), "92650", "remote execution tool (PsExec/WMI) used", "critical",
                    "edr: psexesvc.exe observed", ["insufficient_evidence", "partial_telemetry"],
                    alert_overrides={"agent_name": None, "agent_id": None, "user": None, "source_ip": None}),
        ],
        # ------------------------------ held-out ------------------------------
        "privilege_escalation": [
            Variant("maintenance_sudo", F("benign", "none", True, "sufficient"), "5402", "sudo: successful sudo to root", "low",
                    "{host} sudo: ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/apt-get upgrade -y",
                    ["lookalike"], logs=["CHANGE CHG-3001: monthly patching of {host} by ops, Saturday 06:00 UTC"], alert_overrides={"user": "ops"}),
            Variant("pkexec_exploit", F("malicious", "succeeded", False, "sufficient"), "5403", "sudo: first time user executed sudo", "low",
                    "{host} sudo: www-data : command not allowed ; COMMAND=/usr/bin/sudo -l",
                    ["confirmed_malicious", "multi_event"], ["TA0004"], ["T1068"],
                    logs=["{host} kernel: pkexec[9921]: GCONV_PATH=. exploit pattern (CVE-2021-4034)", "{host} auditd: uid=0 shell spawned by www-data process tree"],
                    alert_overrides={"user": "www-data"}),
            Variant("intern_wrong_password", F("undetermined", "none", None, "sufficient"), "5401", "sudo: incorrect password attempt", "medium",
                    "{host} sudo: {user} : 3 incorrect password attempts ; USER=root ; COMMAND=/bin/systemctl restart nginx",
                    ["ambiguous"], logs=["{user} is not in sudoers; account created 2 weeks ago (intern onboarding)"]),
            Variant("sudo_no_user", F("undetermined", "unknown", None, "missing"), "5401", "sudo: incorrect password attempt", "medium",
                    "sudo: pam_unix(sudo:auth): authentication failure", ["insufficient_evidence", "partial_telemetry"], alert_overrides={"user": None}),
            Variant("suid_in_tmp", F("malicious", "unknown", False, "sufficient"), "554", "file added to the system", "medium",
                    "fim: /tmp/.x/bash added on {host} with mode 4755 owner root",
                    ["unseen_combination"], ["TA0004"], ["T1548.001"], logs=["no package or deployment created /tmp/.x/bash"]),
            Variant("unsigned_module", F("undetermined", "unknown", None, "partial"), "554", "file added to the system", "medium",
                    "{host} kernel: module verification failed: signature and/or required key missing - tainting kernel (vboxdrv)",
                    ["ambiguous", "partial_telemetry"]),
        ],
        "data_exfiltration": [
            Variant("nightly_backup", F("benign", "none", True, "sufficient"), "86601", "large outbound data transfer", "critical",
                    "netflow: {int_ip} -> {ext_ip}:443 41.2 GB in 02:00-03:10 UTC",
                    ["lookalike"], logs=["{ext_ip} is backup-provider ingest (contract BK-17); nightly job 'restic-nightly' on {host} exited 0"]),
            Variant("archive_and_upload", F("malicious", "succeeded", False, "sufficient"), "86601", "large outbound data transfer", "critical",
                    "netflow: {int_ip} -> {ext_ip}:443 3.2 GB at 23:41 UTC",
                    ["confirmed_malicious", "multi_event"], ["TA0009", "TA0010"], ["T1560.001", "T1567"],
                    related=[{"rule_id": "554", "rule_description": "file added to the system", "severity": "medium", "minutes": -12,
                              "raw_log": "fim: /tmp/fin_q3.7z added (3.2 GB) on {host}"}],
                    logs=["{ext_ip} first seen today; no other host has ever contacted it", "7z.exe a -p fin_q3.7z \\\\files-02\\finance by {user}"]),
            Variant("dlp_block", F("malicious", "blocked", False, "sufficient"), "86601", "large outbound data transfer", "critical",
                    "dlp: blocked upload of 2,400 card numbers from {int_ip} to pastebin.example",
                    ["confirmed_malicious"], logs=["proxy: request denied by DLP policy PCI-01; 0 bytes transferred"]),
            Variant("bytes_only", F("undetermined", "unknown", None, "missing"), "86601", "large outbound data transfer", "critical",
                    "netflow summary: 2.1 GB outbound (endpoints not recorded)", ["insufficient_evidence", "partial_telemetry"],
                    alert_overrides={"source_ip": None, "dest_ip": None}),
            Variant("registry_push", F("benign", "none", None, "sufficient"), "86601", "large outbound data transfer", "critical",
                    "netflow: {int_ip} -> {ext_ip}:443 6.4 GB",
                    ["lookalike"], logs=["{ext_ip} resolves to registry.corp-cloud.example (company container registry)",
                                         "ci: build-07 pipeline #8812 'docker push app:1.42' succeeded"]),
        ],
        "lateral_movement": [
            Variant("unknown_rule_smb", F("undetermined", "unknown", None, "partial"), "990012", "custom: anomalous SMB session", "high",
                    "smb session {int_ip} -> files-02", ["unknown_rule", "partial_telemetry"]),
            Variant("wmi_from_infected", F("malicious", "succeeded", False, "sufficient"), "18149", "Windows: remote logon / remote service", "medium",
                    "4624 logon type 3 on {host} from {int_ip}; wmiprvse.exe spawned cmd.exe /c whoami",
                    ["confirmed_malicious", "multi_event"], ["TA0008"], ["T1047"],
                    related=[{"rule_id": "87105", "rule_description": "VirusTotal: alert - malicious file", "severity": "critical", "minutes": -30,
                              "raw_log": "VirusTotal: 44/71 engines flag dropper on source host {int_ip}"}],
                    logs=["the source {int_ip} had a confirmed malware execution 30 minutes earlier (case IR-221 open)"]),
            Variant("rdp_spray_blocked", F("malicious", "blocked", False, "sufficient"), "18149", "Windows: remote logon / remote service", "medium",
                    "4625 failed logons from {int_ip} to 37 hosts over RDP in 5 min (NLA rejected)",
                    ["confirmed_malicious"], ["TA0008"], ["T1021.001"], logs=["no 4624 success from {int_ip} on any host"]),
            Variant("sccm_push", F("benign", "none", True, "sufficient"), "18149", "Windows: remote logon / remote service", "medium",
                    "4624 logon type 3 on {host} from mgmt-02 ({int_ip}) by CORP\\sccm_push; ccmsetup.exe started",
                    ["lookalike"], logs=["SCCM client push DEP-1010 approved for all workstations this week"]),
            Variant("unknown_rule_empty", F("undetermined", "unknown", None, "missing"), "990020", "", "high",
                    "", ["unknown_rule", "insufficient_evidence"], alert_overrides={"rule_description": None, "raw_log": None}),
        ],
        "multi_event_context": [
            Variant("service_alone", F("undetermined", "none", None, "sufficient"), "7045", "Windows: a new service was installed", "medium",
                    "7045: service 'UpdaterSvc' installed on {host}, path C:\\ProgramData\\Updater\\upd.exe, by {user}",
                    ["ambiguous", "multi_event"], logs=["upd.exe is not signed; no other activity recorded for {host} today"]),
            Variant("service_after_phish", F("malicious", "succeeded", False, "sufficient"), "7045", "Windows: a new service was installed", "medium",
                    "7045: service 'UpdaterSvc' installed on {host}, path C:\\ProgramData\\Updater\\upd.exe, by {user}",
                    ["multi_event", "confirmed_malicious"], ["TA0003"], ["T1543.003"],
                    related=[{"rule_id": "87105", "rule_description": "VirusTotal: alert - malicious file", "severity": "critical", "minutes": -20,
                              "raw_log": "VirusTotal: Outlook attachment Q3_report.docm opened by {user} on {host} (macro dropper)"},
                             {"rule_id": "92100", "rule_description": "DNS query anomaly (long or high-entropy name)", "severity": "medium", "minutes": -5,
                              "raw_log": "query[A] k2jd9x.dyn-c2.example from {int_ip}"}]),
            Variant("service_ticketed", F("benign", "none", True, "sufficient"), "7045", "Windows: a new service was installed", "medium",
                    "7045: service 'UpdaterSvc' installed on {host}, path C:\\ProgramData\\Updater\\upd.exe, by {user}",
                    ["multi_event", "lookalike"],
                    related=[{"rule_id": "990040", "rule_description": "custom: change-management notice", "severity": "low", "minutes": -2,
                              "raw_log": "CHANGE CHG-4410: vendor updater service rollout to {host} approved, installer run by {user}"}]),
            Variant("service_host_dark", F("undetermined", "unknown", None, "partial"), "7045", "Windows: a new service was installed", "medium",
                    "7045: service 'UpdaterSvc' installed on {host}",
                    ["multi_event", "partial_telemetry"], logs=["{host} stopped sending logs 3 minutes after this event"]),
        ],
        "conflicting_evidence": [
            Variant("ml_attack_backup", F("benign", "none", True, "sufficient"), "86601", "large outbound data transfer", "critical",
                    "netflow: {int_ip} -> {ext_ip}:443 38.0 GB in 01:00-02:30 UTC",
                    ["conflict_ml_llm", "lookalike"], logs=["{ext_ip} is backup-provider ingest (contract BK-17); job 'veeam-offsite' completed"],
                    ml={"model_family": "cnn_cicids2017", "predicted_class": "attack", "confidence": 0.97}),
            Variant("ml_benign_c2", F("malicious", "succeeded", False, "sufficient"), "92100", "DNS query anomaly (long or high-entropy name)", "medium",
                    "proxy: {int_ip} -> {ext_ip}:8443 beacon every 300 s +/- 5 s for 19 h",
                    ["conflict_ml_llm", "confirmed_malicious"], ["TA0011"], ["T1071.001"],
                    logs=["threat-intel: {ext_ip} is a Cobalt Strike team server (confidence high)", "edr: rundll32.exe on {host} owns the connection"],
                    ml={"model_family": "cnn_cicids2017", "predicted_class": "benign", "confidence": 0.90}),
            Variant("ml_attack_scan_blocked", F("malicious", "blocked", False, "sufficient"), "40111", "multiple connection attempts to closed ports", "high",
                    "firewall: DROP {ext_ip} -> {int_ip} 1,200 SYNs to closed ports in 60 s",
                    ["conflict_ml_llm"], logs=["no ACCEPT from {ext_ip} on any rule; no established sessions"],
                    ml={"model_family": "cnn_cicids2017", "predicted_class": "attack", "confidence": 0.99}),
            Variant("ml_benign_no_evidence", F("undetermined", "unknown", None, "missing"), "990031", "", "high",
                    "", ["conflict_ml_llm", "unknown_rule", "insufficient_evidence"],
                    ml={"model_family": "lstm_nslkdd", "predicted_class": "benign", "confidence": 0.81},
                    alert_overrides={"rule_description": None, "raw_log": None, "source_ip": None}),
        ],
    }


def _rng_for(seed: int, family: str, instance: int) -> random.Random:
    return random.Random(seed * 1_000_003 + zlib.crc32(f"{family}:{instance}".encode()))


def _entities(rng: random.Random) -> dict[str, str]:
    return {
        "int_ip": rng.choice(_INTERNAL).format(rng.randint(10, 250)),
        "ext_ip": rng.choice(_EXTERNAL).format(rng.randint(10, 250)),
        "host": rng.choice(_HOSTS),
        "user": rng.choice(_USERS),
    }


def _fill(text: Any, ents: dict[str, str]) -> Any:
    if isinstance(text, str):
        return text.format(**ents)
    return text


def _build_case(family: str, split: str, variant: Variant, instance: int, seed: int) -> dict[str, Any]:
    rng = _rng_for(seed, family, instance)
    ents = _entities(rng)
    base_ts = datetime(2026, 7, 1, tzinfo=timezone.utc) + timedelta(
        days=rng.randint(0, 60), hours=rng.randint(0, 23), minutes=rng.randint(0, 59)
    )
    expected, rule = label(variant.facts)
    case_id = f"{family}.{variant.key}.{instance}"
    catalogue = RULE_CATALOGUE.get(variant.rule_id)
    alert = {
        "id": f"v2-{case_id}",
        "ts": base_ts.isoformat().replace("+00:00", "Z"),
        "severity": variant.severity,
        "severity_raw": catalogue["level"] if catalogue else None,
        "rule_id": variant.rule_id,
        "rule_description": variant.rule_description or None,
        "source_ip": ents["ext_ip"] if "{ext_ip}" in variant.raw_log else ents["int_ip"],
        "dest_ip": None,
        "user": ents["user"],
        "agent_id": ents["host"],
        "agent_name": ents["host"],
        "mitre_tactics": list(variant.mitre_tactics),
        "mitre_techniques": list(variant.mitre_techniques),
        "raw_log": _fill(variant.raw_log, ents) or None,
        "source": "wazuh",
    }
    for key, value in variant.alert_overrides.items():
        alert[key] = _fill(value, ents)

    related = []
    for position, rel in enumerate(variant.related):
        ts = base_ts + timedelta(minutes=rel.get("minutes", -1))
        related.append(
            {
                "id": f"v2-{case_id}-r{position}",
                "ts": ts.isoformat().replace("+00:00", "Z"),
                "severity": rel["severity"],
                "rule_id": rel["rule_id"],
                "rule_description": rel["rule_description"],
                "source_ip": alert["source_ip"],
                "user": alert["user"],
                "agent_id": alert["agent_id"],
                "raw_log": _fill(rel["raw_log"], ents),
                "source": "wazuh",
            }
        )

    return {
        "case_id": case_id,
        "family": family,
        "variant": variant.key,
        "instance": instance,
        "split": split,
        "tags": list(variant.tags),
        "alert": alert,
        "related_alerts": related,
        "log_entries": [_fill(line, ents) for line in variant.logs],
        "ml_result": copy.deepcopy(variant.ml),
        "facts": dict(variant.facts),
        "expected_label": expected,
        "playbook_rule": rule,
    }


def build_benchmark(seed: int = DEFAULT_SEED) -> dict[str, list[dict[str, Any]]]:
    """Deterministically build ``{"dev": [...], "heldout": [...]}``."""
    families = _families()
    assert set(families) == set(DEV_FAMILIES) | set(HELDOUT_FAMILIES)
    splits: dict[str, list[dict[str, Any]]] = {"dev": [], "heldout": []}
    for split, names in (("dev", DEV_FAMILIES), ("heldout", HELDOUT_FAMILIES)):
        for family in names:
            for variant in families[family]:
                for instance in range(1, INSTANCES_PER_VARIANT + 1):
                    splits[split].append(_build_case(family, split, variant, instance, seed))
    return splits


# --------------------------------------------------------------------------- #
# Serialisation, manifest, freeze                                              #
# --------------------------------------------------------------------------- #


def canonical_bytes(payload: Any) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _label_counts(cases: list[dict[str, Any]]) -> dict[str, int]:
    return {lab: sum(1 for c in cases if c["expected_label"] == lab) for lab in LABELS}


def build_manifest(splits: dict[str, list[dict[str, Any]]], seed: int, file_hashes: dict[str, str]) -> dict[str, Any]:
    return {
        "benchmark": "heimdall-triage",
        "benchmark_version": BENCHMARK_VERSION,
        "playbook_version": PLAYBOOK_VERSION,
        "seed": seed,
        "instances_per_variant": INSTANCES_PER_VARIANT,
        "split_strategy": "by scenario family; dev and held-out families are disjoint",
        "families": {"dev": list(DEV_FAMILIES), "heldout": list(HELDOUT_FAMILIES)},
        "label_counts": {split: _label_counts(cases) for split, cases in splits.items()},
        "files": {
            f"{split}.json": {"sha256": file_hashes[split], "cases": len(cases)} for split, cases in splits.items()
        },
        "scenarios": [
            {
                "case_id": c["case_id"],
                "split": c["split"],
                "family": c["family"],
                "label": c["expected_label"],
                "playbook_rule": c["playbook_rule"],
                "tags": c["tags"],
            }
            for split in ("dev", "heldout")
            for c in splits[split]
        ],
        "heldout_frozen": True,
        "heldout_policy": (
            "The held-out file is frozen: its sha256 is recorded here before any prompt tuning. "
            "The runner refuses to evaluate a held-out file whose hash differs, and the builder "
            "refuses to overwrite it without --unfreeze."
        ),
        "independent_labeling": {
            "second_labeler": None,
            "cohens_kappa": None,
            "limitation": (
                "No independent second labeling has been performed yet. Labels are produced by one "
                "author through the documented playbook (src/evaluation/triage/playbook.py). Record a "
                "teammate's labels in labels_secondary.json and run "
                "`python scripts/build_triage_benchmark.py --kappa labels_secondary.json`."
            ),
        },
        "v1_benchmark_limitation": (
            "fixtures/datasets/triage_eval_100.json maps four rule IDs one-to-one onto the four labels; "
            "a rule-ID lookup scores 100%, so v1 is a smoke fixture, not evidence of triage quality."
        ),
    }


class FrozenBenchmarkError(RuntimeError):
    """The frozen held-out split does not match its recorded hash."""


def write_benchmark(out_dir: Path, seed: int = DEFAULT_SEED, *, unfreeze: bool = False) -> dict[str, Any]:
    """Write dev.json, heldout.json and manifest.json; honour the held-out freeze."""
    out_dir.mkdir(parents=True, exist_ok=True)
    splits = build_benchmark(seed)
    payloads = {split: canonical_bytes({"benchmark_version": BENCHMARK_VERSION, "split": split, "cases": cases})
                for split, cases in splits.items()}
    hashes = {split: sha256_bytes(data) for split, data in payloads.items()}

    manifest_path = out_dir / "manifest.json"
    heldout_path = out_dir / "heldout.json"
    if heldout_path.exists() and manifest_path.exists() and not unfreeze:
        frozen = json.loads(manifest_path.read_text(encoding="utf-8"))["files"]["heldout.json"]["sha256"]
        if frozen != hashes["heldout"]:
            raise FrozenBenchmarkError(
                "held-out split is frozen and the rebuilt split differs "
                f"(frozen {frozen[:12]}..., rebuilt {hashes['heldout'][:12]}...); rerun with --unfreeze "
                "only if you are deliberately creating a new benchmark version"
            )

    for split, data in payloads.items():
        (out_dir / f"{split}.json").write_bytes(data)
    manifest = build_manifest(splits, seed, hashes)
    manifest_path.write_bytes(canonical_bytes(manifest))
    return manifest


def load_split(bench_dir: Path, split: str, *, verify: bool = True) -> list[dict[str, Any]]:
    """Load a split, verifying its hash against the manifest (always for held-out)."""
    path = bench_dir / f"{split}.json"
    data = path.read_bytes()
    manifest = json.loads((bench_dir / "manifest.json").read_text(encoding="utf-8"))
    expected = manifest["files"][f"{split}.json"]["sha256"]
    if (verify or split == "heldout") and sha256_bytes(data) != expected:
        raise FrozenBenchmarkError(f"{path} does not match the manifest hash; refusing to evaluate")
    return json.loads(data)["cases"]
