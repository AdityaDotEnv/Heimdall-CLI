"""MITRE ATT&CK mapping for detector and triage output (issue #120, TG#5).

Three jobs:

**Map a detector's attack class to ATT&CK.** The tables below are curated per
dataset: CICIDS2017 and NSL-KDD label their traffic with attack families, and
each family has a defensible tactic/technique. The mapping is a lookup, not an
inference -- every entry is listed in ``docs/mitre_mapping.md`` with its
reasoning, so a reviewer can disagree with a specific row rather than with the
idea.

**Refuse to map what cannot be mapped.** The shipped checkpoints are binary:
the CNN emits ``attack``/``benign`` and the LSTM ``anomaly``/``benign``. "This
flow is anomalous" does not identify a technique, and inventing one would be a
fabrication dressed as a detection. Those classes resolve to
``MappingBasis.UNMAPPABLE`` with a reason, and the system says so.

**Validate IDs the model produced.** The LLM is asked to cite technique IDs,
and a plausible-looking ``T1021.999`` is exactly the kind of thing it will
invent. ``validate_techniques`` separates the real from the imagined, and the
hallucination guard drops the latter.

The technique set here is a curated subset of ATT&CK Enterprise, not a
complete copy. ``is_known_technique`` therefore answers "is this one of the
techniques this system knows about", and the docs say so -- an unrecognised ID
is reported as unknown rather than as proof that ATT&CK has no such technique.
"""

from __future__ import annotations

import logging
import re
from typing import Iterable, Optional

from src.models.mitre import MappingBasis, MitreMapping

logger = logging.getLogger(__name__)

#: ATT&CK Enterprise tactics in kill-chain order. Used to sort a per-incident
#: coverage view so a reviewer reads the attack in the order it happened
#: rather than in the order the detectors happened to fire.
TACTIC_ORDER: tuple[str, ...] = (
    "TA0043",  # Reconnaissance
    "TA0042",  # Resource Development
    "TA0001",  # Initial Access
    "TA0002",  # Execution
    "TA0003",  # Persistence
    "TA0004",  # Privilege Escalation
    "TA0005",  # Defense Evasion
    "TA0006",  # Credential Access
    "TA0007",  # Discovery
    "TA0008",  # Lateral Movement
    "TA0009",  # Collection
    "TA0011",  # Command and Control
    "TA0010",  # Exfiltration
    "TA0040",  # Impact
)

TACTIC_NAMES: dict[str, str] = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command and Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

#: Techniques this system knows. A curated subset of ATT&CK Enterprise,
#: covering everything the mappings below reference plus the techniques a SOC
#: LLM most often cites. Extending it is a documentation change, not a code one.
KNOWN_TECHNIQUES: dict[str, str] = {
    "T1595": "Active Scanning",
    "T1595.001": "Scanning IP Blocks",
    "T1046": "Network Service Discovery",
    "T1018": "Remote System Discovery",
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    "T1040": "Network Sniffing",
    "T1566": "Phishing",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1190": "Exploit Public-Facing Application",
    "T1133": "External Remote Services",
    "T1078": "Valid Accounts",
    "T1078.003": "Local Accounts",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1110.004": "Credential Stuffing",
    "T1059": "Command and Scripting Interpreter",
    "T1203": "Exploitation for Client Execution",
    "T1068": "Exploitation for Privilege Escalation",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1134": "Access Token Manipulation",
    "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol",
    "T1021.002": "SMB/Windows Admin Shares",
    "T1021.004": "SSH",
    "T1210": "Exploitation of Remote Services",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols",
    "T1071.004": "DNS",
    "T1090": "Proxy",
    "T1573": "Encrypted Channel",
    "T1041": "Exfiltration Over C2 Channel",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1560": "Archive Collected Data",
    "T1560.001": "Archive via Utility",
    "T1005": "Data from Local System",
    "T1499": "Endpoint Denial of Service",
    "T1499.002": "Service Exhaustion Flood",
    "T1498": "Network Denial of Service",
    "T1498.001": "Direct Network Flood",
    "T1485": "Data Destruction",
    "T1486": "Data Encrypted for Impact",
    "T1505": "Server Software Component",
    "T1505.003": "Web Shell",
    "T1059.007": "JavaScript",
    "T1189": "Drive-by Compromise",
    "T1573.002": "Asymmetric Cryptography",
    "T1055": "Process Injection",
    "T1543": "Create or Modify System Process",
    "T1070": "Indicator Removal",
    "T1562": "Impair Defenses",
}

#: ``T1234`` or ``T1234.567``. Anything else is malformed, not merely unknown.
_TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


# --------------------------------------------------------------------------- #
# Detector class -> ATT&CK                                                      #
# --------------------------------------------------------------------------- #

#: CICIDS2017 attack families. Keys are lower-cased and punctuation-stripped
#: so "Web Attack - Brute Force" and "web_attack_brute_force" both resolve.
CICIDS2017_MAPPING: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "benign": ((), ()),
    "ddos": (("TA0040",), ("T1498", "T1498.001")),
    "dos hulk": (("TA0040",), ("T1499", "T1499.002")),
    "dos goldeneye": (("TA0040",), ("T1499", "T1499.002")),
    "dos slowloris": (("TA0040",), ("T1499", "T1499.002")),
    "dos slowhttptest": (("TA0040",), ("T1499", "T1499.002")),
    "portscan": (("TA0007",), ("T1046", "T1595.001")),
    "ftp-patator": (("TA0006",), ("T1110", "T1110.001")),
    "ssh-patator": (("TA0006",), ("T1110", "T1110.001", "T1021.004")),
    "bot": (("TA0011",), ("T1071", "T1071.001")),
    "infiltration": (("TA0001", "TA0002"), ("T1203", "T1189")),
    "heartbleed": (("TA0006",), ("T1190",)),
    "web attack brute force": (("TA0006",), ("T1110", "T1110.001")),
    "web attack xss": (("TA0001",), ("T1189", "T1059.007")),
    "web attack sql injection": (("TA0001",), ("T1190",)),
}

#: NSL-KDD attack families. The dataset groups them into four categories
#: (DoS, Probe, R2L, U2R); the per-family rows are the useful granularity.
NSLKDD_MAPPING: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "normal": ((), ()),
    # DoS
    "neptune": (("TA0040",), ("T1498", "T1498.001")),
    "smurf": (("TA0040",), ("T1498", "T1498.001")),
    "back": (("TA0040",), ("T1499",)),
    "teardrop": (("TA0040",), ("T1499",)),
    "pod": (("TA0040",), ("T1499",)),
    "land": (("TA0040",), ("T1499",)),
    "apache2": (("TA0040",), ("T1499", "T1499.002")),
    "udpstorm": (("TA0040",), ("T1498",)),
    "processtable": (("TA0040",), ("T1499", "T1499.002")),
    "mailbomb": (("TA0040",), ("T1499",)),
    # Probe
    "satan": (("TA0007",), ("T1046", "T1595")),
    "ipsweep": (("TA0007",), ("T1018", "T1595.001")),
    "portsweep": (("TA0007",), ("T1046", "T1595.001")),
    "nmap": (("TA0007",), ("T1046", "T1595.001")),
    "mscan": (("TA0007",), ("T1046",)),
    "saint": (("TA0007",), ("T1046",)),
    # R2L -- remote to local
    "guess_passwd": (("TA0006",), ("T1110", "T1110.001")),
    "ftp_write": (("TA0001",), ("T1133",)),
    "imap": (("TA0001",), ("T1190",)),
    "phf": (("TA0001",), ("T1190",)),
    "multihop": (("TA0008",), ("T1021",)),
    "warezmaster": (("TA0001",), ("T1133",)),
    "warezclient": (("TA0001",), ("T1133",)),
    "spy": (("TA0009",), ("T1005",)),
    "snmpgetattack": (("TA0007",), ("T1046",)),
    "snmpguess": (("TA0006",), ("T1110",)),
    "httptunnel": (("TA0011",), ("T1071", "T1071.001")),
    "sendmail": (("TA0001",), ("T1190",)),
    "named": (("TA0001",), ("T1190",)),
    "xlock": (("TA0006",), ("T1110",)),
    "xsnoop": (("TA0009",), ("T1005",)),
    "worm": (("TA0008",), ("T1210",)),
    # U2R -- user to root
    "buffer_overflow": (("TA0004",), ("T1068",)),
    "rootkit": (("TA0005",), ("T1070",)),
    "loadmodule": (("TA0004",), ("T1068",)),
    "perl": (("TA0004",), ("T1059",)),
    "sqlattack": (("TA0001",), ("T1190",)),
    "xterm": (("TA0004",), ("T1068",)),
    "ps": (("TA0004",), ("T1068",)),
}

#: Wazuh rule groups, for alerts the SIEM did not tag with ATT&CK itself.
#: This is the fallback the issue asks for: most Wazuh rules carry no mitre
#: block, and a group name is the next best structured signal available.
WAZUH_GROUP_MAPPING: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "authentication_failed": (("TA0006",), ("T1110",)),
    "authentication_failures": (("TA0006",), ("T1110", "T1110.001")),
    "authentication_success": (("TA0001",), ("T1078",)),
    "invalid_login": (("TA0006",), ("T1110",)),
    "win_authentication_failed": (("TA0006",), ("T1110",)),
    "brute_force": (("TA0006",), ("T1110", "T1110.001")),
    "recon": (("TA0007",), ("T1046",)),
    "web_scan": (("TA0007",), ("T1595",)),
    "sql_injection": (("TA0001",), ("T1190",)),
    "web_appsec": (("TA0001",), ("T1190",)),
    "attack": (("TA0001",), ("T1190",)),
    "rootcheck": (("TA0005",), ("T1070",)),
    "rootkit": (("TA0005",), ("T1070",)),
    "virus": (("TA0002",), ("T1203",)),
    "malware": (("TA0002",), ("T1203",)),
    "privilege_escalation": (("TA0004",), ("T1068",)),
    "syscheck": (("TA0003",), ("T1543",)),
    "policy_violation": (("TA0005",), ("T1562",)),
    "exfiltration": (("TA0010",), ("T1041",)),
}

#: Classes a binary detector emits. They mean "this looks wrong", which is not
#: a technique. Listed explicitly so they resolve to a stated refusal rather
#: than falling through to "unknown class".
BINARY_CLASSES: frozenset[str] = frozenset({"attack", "anomaly", "malicious", "benign", "normal"})

def _normalise(value: str) -> str:
    """Fold a class label to its lookup key.

    Dataset labels arrive in several spellings -- "SSH-Patator",
    "ssh_patator", "Web Attack - Brute Force" -- so punctuation is folded to
    single spaces and the result lower-cased. Table keys go through the same
    function at import, so both sides agree by construction rather than by the
    author remembering to spell keys the normalised way.
    """
    cleaned = re.sub(r"[^a-z0-9]+", " ", str(value).strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _normalised_table(
    table: dict[str, tuple[tuple[str, ...], tuple[str, ...]]],
) -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    return {_normalise(key): value for key, value in table.items()}


_DATASET_TABLES: dict[str, dict[str, tuple[tuple[str, ...], tuple[str, ...]]]] = {
    "cnn_cicids2017": _normalised_table(CICIDS2017_MAPPING),
    "lstm_nslkdd": _normalised_table(NSLKDD_MAPPING),
}

_WAZUH_GROUPS_NORMALISED = _normalised_table(WAZUH_GROUP_MAPPING)


def map_detector_class(model_family: str, predicted_class: str) -> MitreMapping:
    """ATT&CK for one detector output.

    Returns a mapping whose ``basis`` says how it was reached, including the
    cases where nothing can honestly be said.
    """
    family = str(getattr(model_family, "value", model_family)).lower()
    table = _DATASET_TABLES.get(family)
    key = _normalise(predicted_class)

    if table is None:
        return MitreMapping(
            basis=MappingBasis.UNMAPPABLE,
            source=f"detector:{family}",
            reason=f"no ATT&CK table for model family {family!r}",
        )

    # "benign"/"normal" is a real answer: nothing happened, so no technique.
    if key in ("benign", "normal"):
        return MitreMapping(
            basis=MappingBasis.NOT_APPLICABLE,
            source=f"detector:{family}",
            reason="benign classification carries no ATT&CK technique",
        )

    if key in BINARY_CLASSES:
        return MitreMapping(
            basis=MappingBasis.UNMAPPABLE,
            source=f"detector:{family}",
            reason=(
                f"{predicted_class!r} is a binary verdict, not an attack class; "
                f"identifying a technique needs a multiclass model or a labelled "
                f"dataset replay"
            ),
        )

    entry = table.get(key)
    if entry is None:
        return MitreMapping(
            basis=MappingBasis.UNMAPPABLE,
            source=f"detector:{family}",
            reason=f"{predicted_class!r} is not a known {family} attack class",
        )

    tactics, techniques = entry
    return MitreMapping(
        tactics=list(tactics),
        techniques=list(techniques),
        basis=MappingBasis.DATASET_CLASS,
        source=f"detector:{family}",
        reason=f"curated mapping for {family} class {predicted_class!r}",
    )


def map_wazuh_groups(groups: Iterable[str]) -> MitreMapping:
    """ATT&CK for a Wazuh alert the SIEM did not tag itself."""
    tactics: list[str] = []
    techniques: list[str] = []
    matched: list[str] = []

    for group in groups or ():
        entry = _WAZUH_GROUPS_NORMALISED.get(_normalise(group))
        if entry is None:
            continue
        matched.append(group)
        for tactic in entry[0]:
            if tactic not in tactics:
                tactics.append(tactic)
        for technique in entry[1]:
            if technique not in techniques:
                techniques.append(technique)

    if not matched:
        return MitreMapping(
            basis=MappingBasis.UNMAPPABLE,
            source="wazuh:rule_groups",
            reason="no rule group matched the fallback table",
        )

    return MitreMapping(
        tactics=tactics,
        techniques=techniques,
        basis=MappingBasis.RULE_GROUP,
        source="wazuh:rule_groups",
        reason=f"fallback mapping from rule group(s): {', '.join(matched)}",
    )


# --------------------------------------------------------------------------- #
# Validation                                                                    #
# --------------------------------------------------------------------------- #


def is_well_formed_technique(value: str) -> bool:
    """Whether `value` has the shape of a technique ID."""
    return bool(_TECHNIQUE_PATTERN.match(str(value).strip().upper()))


def is_known_technique(value: str) -> bool:
    """Whether `value` is a technique this system knows, by exact match.

    Membership is exact, including for sub-techniques. An earlier version
    accepted any sub-technique whose parent was known, which sounds generous
    but defeats the main thing this check exists for: ``T1021.999`` is not a
    real technique, and it is precisely the shape a language model invents
    when asked to cite one. Accepting it because ``T1021`` exists would wave
    through the most convincing fabrications while catching only the clumsy
    ones.

    The cost is that a genuine sub-technique missing from the curated set is
    rejected. That is the safer direction for a security tool -- a real ID
    dropped is a gap in a report, a fabricated one kept is a false finding an
    analyst may act on -- and the fix is a one-line addition to
    ``KNOWN_TECHNIQUES``, documented in ``docs/mitre_mapping.md``.
    """
    return str(value).strip().upper() in KNOWN_TECHNIQUES


def validate_techniques(values: Iterable[str]) -> tuple[list[str], list[str]]:
    """Split technique IDs into ``(valid, invalid)``.

    Invalid covers both malformed strings and well-formed IDs this system does
    not recognise. The caller decides what to do with them; the guard drops
    them from the triage result.
    """
    valid: list[str] = []
    invalid: list[str] = []
    for value in values or ():
        candidate = str(value).strip().upper()
        if is_well_formed_technique(candidate) and is_known_technique(candidate):
            if candidate not in valid:
                valid.append(candidate)
        elif candidate:
            invalid.append(str(value))
    return valid, invalid


def technique_name(value: str) -> Optional[str]:
    candidate = str(value).strip().upper()
    if candidate in KNOWN_TECHNIQUES:
        return KNOWN_TECHNIQUES[candidate]
    if "." in candidate:
        parent = candidate.split(".", 1)[0]
        name = KNOWN_TECHNIQUES.get(parent)
        return f"{name} (sub-technique)" if name else None
    return None


# --------------------------------------------------------------------------- #
# Kill-chain presentation                                                       #
# --------------------------------------------------------------------------- #


def sort_tactics(tactics: Iterable[str]) -> list[str]:
    """Tactics in kill-chain order; unrecognised ones sort last, stably."""
    unique = []
    for tactic in tactics or ():
        candidate = str(tactic).strip().upper()
        if candidate and candidate not in unique:
            unique.append(candidate)
    return sorted(
        unique,
        key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else len(TACTIC_ORDER),
    )


def kill_chain_summary(tactics: Iterable[str]) -> list[str]:
    """Readable kill-chain lines for the report and the REPL."""
    ordered = sort_tactics(tactics)
    if not ordered:
        return ["no ATT&CK tactics mapped for this incident"]
    return [
        f"{index}. {tactic}  {TACTIC_NAMES.get(tactic, 'unrecognised tactic')}"
        for index, tactic in enumerate(ordered, start=1)
    ]
