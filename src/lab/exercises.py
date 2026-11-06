"""The controlled exercise catalogue (issue #156, QoL#5).

Each entry names a controlled security exercise, the ATT&CK technique it maps
to, which telemetry it should produce and which detection layer ought to notice
it. It is a *validation checklist*, not an attack toolkit.

**This module does not contain or run attack procedures.** Generating adversary
behaviour is the job of the established, audited frameworks the challenge names
-- Atomic Red Team and MITRE CALDERA -- run by the lab's own operator on the
lab's own target host. An entry therefore points at the external test that
produces the behaviour (by its catalogue identifier) rather than reproducing a
payload here. That keeps this repository free of runnable offensive content, and
it keeps the exercises anchored to a reviewed source instead of something
hand-written.

The harness consumes these to know what telemetry to expect and which layers
should fire, so a missed detection can be diagnosed; see
``src/lab/records.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.lab.records import DetectionLayer


@dataclass(frozen=True)
class Exercise:
    """A controlled simulation, referenced by its external test and expectations."""

    name: str
    description: str
    attack_technique: str
    attack_tactic: str
    #: The external framework and test that produces this behaviour. An
    #: identifier to look up and run under that tool, not a payload.
    reference: str
    #: Log sources that should show the activity, for the visibility check.
    expected_telemetry: tuple[str, ...]
    #: Which layers ought to notice. A detection by a different layer is still a
    #: detection; the record states which actually fired.
    expected_layers: tuple[DetectionLayer, ...]
    expected_wazuh_rules: tuple[str, ...] = ()
    benign_control: bool = False
    #: What must be configured on the target for the activity to be observable.
    requires: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "attack_technique": self.attack_technique,
            "attack_tactic": self.attack_tactic,
            "reference": self.reference,
            "expected_telemetry": list(self.expected_telemetry),
            "expected_layers": [layer.value for layer in self.expected_layers],
            "expected_wazuh_rules": list(self.expected_wazuh_rules),
            "benign_control": self.benign_control,
            "requires": list(self.requires),
            "notes": self.notes,
        }


#: The checklist. Every attack exercise maps to an ATT&CK technique the
#: detectors or the Wazuh ruleset plausibly cover -- an exercise nothing could
#: notice would measure the catalogue, not the system -- and every one names an
#: external test to run under Atomic Red Team or CALDERA rather than a payload.
EXERCISES: tuple[Exercise, ...] = (
    Exercise(
        name="ssh-brute-force",
        description="Repeated failed SSH authentications against the target",
        attack_technique="T1110.001",
        attack_tactic="TA0006",
        reference="Atomic Red Team T1110.001 (run via Invoke-AtomicTest on the attacker host)",
        expected_telemetry=("/var/log/auth.log", "wazuh-agent"),
        expected_layers=(DetectionLayer.WAZUH_RULE, DetectionLayer.CORRELATION),
        expected_wazuh_rules=("5710", "5712", "5551"),
        requires=("sshd logging to auth.log", "Wazuh agent enrolled on the target"),
        notes="The canonical loud exercise; a severity-threshold rule should catch it.",
    ),
    Exercise(
        name="valid-account-login-after-failures",
        description="A successful login following a burst of failures, i.e. a guessed credential",
        attack_technique="T1078",
        attack_tactic="TA0005",
        reference="Atomic Red Team T1078 (valid accounts), paired with the brute-force exercise",
        expected_telemetry=("/var/log/auth.log", "wazuh-agent"),
        expected_layers=(DetectionLayer.WAZUH_RULE, DetectionLayer.CORRELATION),
        expected_wazuh_rules=("5715",),
        requires=("a test account whose password is in the exercise wordlist",),
        notes="Tests whether the success-after-failure sequence is correlated, not just logged.",
    ),
    Exercise(
        name="sudo-privilege-escalation",
        description="Abuse of a sudo misconfiguration to run a command as root",
        attack_technique="T1548.003",
        attack_tactic="TA0004",
        reference="Atomic Red Team T1548.003 (sudo caching / NOPASSWD abuse)",
        expected_telemetry=("/var/log/auth.log", "auditd", "wazuh-agent"),
        expected_layers=(DetectionLayer.WAZUH_RULE,),
        expected_wazuh_rules=("5402", "5403"),
        requires=("auditd running on the target", "a deliberately weak sudoers entry"),
    ),
    Exercise(
        name="suspicious-process-execution",
        description="A shell spawned from an unexpected parent, e.g. a web or office process",
        attack_technique="T1059",
        attack_tactic="TA0002",
        reference="MITRE CALDERA ability for command-and-scripting execution, or Atomic T1059",
        expected_telemetry=("auditd", "sysmon-for-linux", "wazuh-agent"),
        expected_layers=(DetectionLayer.WAZUH_RULE, DetectionLayer.ML_LSTM),
        requires=("auditd or sysmon-for-linux configured to log process creation",),
        notes=(
            "Whether the ML layer contributes depends on feature coverage; the record states "
            "which layer actually fired."
        ),
    ),
    Exercise(
        name="network-service-discovery",
        description="A port scan across the lab subnet from the attacker host",
        attack_technique="T1046",
        attack_tactic="TA0007",
        reference="Atomic Red Team T1046, or a controlled nmap sweep confined to the lab subnet",
        expected_telemetry=("firewall/iptables logs", "zeek or tshark capture"),
        expected_layers=(DetectionLayer.WAZUH_RULE,),
        expected_wazuh_rules=("5710",),
        requires=("iptables logging, or Zeek/tshark on the lab network only"),
        notes="Network-visibility tools are for capture and inspection, not detection or attack.",
    ),
    Exercise(
        name="dns-exfiltration",
        description="Data encoded into DNS queries to an attacker-controlled resolver in the lab",
        attack_technique="T1048.001",
        attack_tactic="TA0010",
        reference="MITRE CALDERA exfiltration ability, or Atomic T1048, resolver inside the lab",
        expected_telemetry=("dns query logs", "zeek dns.log"),
        expected_layers=(DetectionLayer.WAZUH_RULE, DetectionLayer.CORRELATION),
        requires=("DNS query logging, or Zeek on the lab network; a resolver confined to the lab"),
    ),
    # ── Benign controls: these must NOT be flagged ──
    Exercise(
        name="benign-admin-login",
        description="A legitimate administrator logging in during business hours",
        attack_technique="",
        attack_tactic="",
        reference="no attack tool; an ordinary authenticated session on the target",
        expected_telemetry=("/var/log/auth.log", "wazuh-agent"),
        expected_layers=(),
        benign_control=True,
        notes="If this is flagged, it is a false positive, which the record captures as such.",
    ),
    Exercise(
        name="benign-backup-job",
        description="A scheduled backup service reading many files in a short window",
        attack_technique="",
        attack_tactic="",
        reference="no attack tool; a normal scheduled job on the target",
        expected_telemetry=("auditd", "wazuh-agent"),
        expected_layers=(),
        benign_control=True,
        notes="Bulk file access that resembles staging but is routine; must not escalate.",
    ),
)


def attack_exercises() -> tuple[Exercise, ...]:
    return tuple(e for e in EXERCISES if not e.benign_control)


def benign_controls() -> tuple[Exercise, ...]:
    return tuple(e for e in EXERCISES if e.benign_control)


def by_name(name: str) -> Exercise | None:
    for exercise in EXERCISES:
        if exercise.name == name:
            return exercise
    return None
