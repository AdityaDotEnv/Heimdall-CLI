"""Tests for scripts/network_audit.py's parsing/classification logic.

The live-capture path (actually running tcpdump) is exercised manually —
see docs/privacy.md § Running the live network audit — since it needs
root/CAP_NET_RAW and a real interface, neither of which every CI runner
has. What's tested here is deterministic and doesn't need either: parsing
tcpdump's text output format, and classifying destination IPs against the
allowlist. Both were also verified once against a real tcpdump capture
during development (see the ticket) — this locks that behaviour in as a
regression test.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "network_audit.py"
_spec = importlib.util.spec_from_file_location("network_audit", _SCRIPT_PATH)
network_audit = importlib.util.module_from_spec(_spec)
sys.modules["network_audit"] = network_audit
_spec.loader.exec_module(network_audit)


SAMPLE_TCPDUMP_OUTPUT = """\
10:00:41.123456 IP 127.0.0.1.51000 > 127.0.0.1.18080: Flags [S], seq 1, win 65495, length 0
10:00:41.123500 IP 127.0.0.1.18080 > 127.0.0.1.51000: Flags [S.], seq 1, ack 2, win 65495, length 0
10:00:42.000001 IP 10.0.0.5.44000 > 93.184.216.34.443: Flags [S], seq 1, win 64240, length 0
10:00:42.500000 IP 10.0.0.5.44001 > 185.199.108.153.443: Flags [S], seq 1, win 64240, length 0
10:00:43.000000 IP6 ::1.55000 > ::1.8080: Flags [S], seq 1, win 65495, length 0
not a tcpdump line at all, should be ignored
"""


def test_tcpdump_line_regex_extracts_destinations():
    dests = set()
    for line in SAMPLE_TCPDUMP_OUTPUT.splitlines():
        match = network_audit._TCPDUMP_LINE_RE.match(line)
        if match:
            dests.add(match.group("dst"))
    assert dests == {"127.0.0.1", "127.0.0.1", "93.184.216.34", "185.199.108.153", "::1"}


def test_is_private_or_loopback():
    assert network_audit._is_private_or_loopback("127.0.0.1")
    assert network_audit._is_private_or_loopback("10.0.0.5")
    assert network_audit._is_private_or_loopback("172.16.5.5")
    assert network_audit._is_private_or_loopback("192.168.1.1")
    assert network_audit._is_private_or_loopback("::1")
    assert not network_audit._is_private_or_loopback("93.184.216.34")
    assert not network_audit._is_private_or_loopback("not-an-ip")


def test_classify_destinations_splits_correctly():
    allowlist_ips = {"api.abuseipdb.com": {"104.16.0.1"}}
    dest_ips = {"127.0.0.1", "10.0.0.5", "104.16.0.1", "93.184.216.34"}

    private, allowed, unexpected = network_audit._classify_destinations(dest_ips, allowlist_ips)

    assert private == {"127.0.0.1", "10.0.0.5"}
    assert allowed == {"104.16.0.1"}
    assert unexpected == {"93.184.216.34"}


def test_classify_destinations_with_no_allowlist_matches_flags_everything_public_as_unexpected():
    dest_ips = {"127.0.0.1", "8.8.8.8", "1.1.1.1"}
    private, allowed, unexpected = network_audit._classify_destinations(dest_ips, {})

    assert private == {"127.0.0.1"}
    assert allowed == set()
    assert unexpected == {"8.8.8.8", "1.1.1.1"}
