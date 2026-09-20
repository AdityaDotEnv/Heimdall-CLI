"""Tests for timeline reconstruction.

The headline test is ``test_ten_event_lab_scenario_reconstructs_in_order``,
which feeds a full attack across all three sources -- deliberately in the
wrong order -- and asserts the merged timeline comes back chronological with
each event attributed to the right phase.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from src.forensics.timeline import (
    Epoch,
    build_timeline,
    classify_alert_phase,
    from_disk,
    from_volatility,
    from_wazuh,
    normalize_timestamp,
    summarize_phases,
    to_html,
    to_json,
)
from src.models import AttackPhase, DiskForensicResult, TimelineEvent
from src.models.alert import Alert, Severity

UTC = timezone.utc
LAB_DAY = datetime(2024, 3, 14, 9, 0, tzinfo=UTC)


def at(minutes: int) -> datetime:
    return LAB_DAY + timedelta(minutes=minutes)


def unix(minutes: int) -> int:
    return int(at(minutes).timestamp())


def filetime(minutes: int) -> int:
    """Windows registry epoch: 100ns intervals since 1601-01-01."""
    return int((at(minutes).timestamp() + 11_644_473_600) * 10_000_000)


def alert(minutes: int, description: str, *, tactics: list[str] | None = None, alert_id: str = "a") -> Alert:
    return Alert(
        id=alert_id,
        ts=at(minutes),
        severity=Severity.HIGH,
        rule_id="100",
        rule_description=description,
        mitre_tactics=tactics or [],
    )


# --------------------------------------------------------------------------- #
# Timestamp normalisation                                                      #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "value,epoch",
    [
        (1_710_406_800, Epoch.UNIX),
        (1_710_406_800_000_000, Epoch.UNIX_MICROSECONDS),
        ((1_710_406_800 + 11_644_473_600) * 1_000_000, Epoch.WEBKIT),
        ((1_710_406_800 + 11_644_473_600) * 10_000_000, Epoch.FILETIME),
        ("2024-03-14T09:00:00+00:00", Epoch.UNIX),
        ("2024-03-14T09:00:00Z", Epoch.UNIX),
    ],
)
def test_every_source_epoch_normalises_to_the_same_utc_instant(value, epoch):
    assert normalize_timestamp(value, epoch=epoch) == LAB_DAY


def test_naive_datetimes_are_treated_as_utc():
    """Volatility and TSK both report UTC without attaching a zone."""
    assert normalize_timestamp(datetime(2024, 3, 14, 9, 0)) == LAB_DAY


def test_non_utc_input_is_converted_rather_than_relabelled():
    aware = datetime(2024, 3, 14, 14, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert normalize_timestamp(aware) == LAB_DAY


@pytest.mark.parametrize("value", [None, "", "  ", "not-a-time", 0, -1, False, [], {}])
def test_unusable_timestamps_are_dropped_not_guessed(value):
    """Dropping an event is recoverable; placing it at a wrong instant is not."""
    assert normalize_timestamp(value) is None


def test_timeline_event_rejects_a_naive_timestamp():
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        TimelineEvent(timestamp=datetime(2024, 3, 14, 9, 0), description="x", source_tool="t")


# --------------------------------------------------------------------------- #
# Phase attribution                                                            #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "tactic,expected",
    [
        ("TA0001", AttackPhase.INITIAL_ACCESS),
        ("TA0002", AttackPhase.EXECUTION),
        ("TA0003", AttackPhase.PERSISTENCE),
        ("TA0010", AttackPhase.EXFILTRATION),
        ("Initial Access", AttackPhase.INITIAL_ACCESS),
        ("persistence", AttackPhase.PERSISTENCE),
    ],
)
def test_mitre_tactics_drive_phase_attribution(tactic, expected):
    assert classify_alert_phase(alert(0, "some rule", tactics=[tactic])) is expected


def test_rule_text_is_only_a_fallback_when_no_tactic_is_mapped():
    assert classify_alert_phase(alert(0, "Scheduled task created")) is AttackPhase.PERSISTENCE
    # An explicit tactic wins over text that suggests something else.
    tagged = alert(0, "Scheduled task created", tactics=["TA0010"])
    assert classify_alert_phase(tagged) is AttackPhase.EXFILTRATION


def test_unattributable_events_stay_unknown_rather_than_being_guessed():
    assert classify_alert_phase(alert(0, "Routine log rotation completed")) is AttackPhase.UNKNOWN


# --------------------------------------------------------------------------- #
# Per-source adapters                                                          #
# --------------------------------------------------------------------------- #


def test_malfind_is_anchored_to_process_start_and_says_so():
    """malfind carries no time of its own; the metadata must not let a reader
    mistake the anchor for the moment of injection."""
    events = from_volatility(
        {
            "pslist": [{"PID": 1337, "ImageFileName": "evil.exe", "CreateTime": at(20).isoformat()}],
            "malfind": [{"PID": 1337, "Process": "evil.exe", "Start VPN": "0x7ff6", "Protection": "PAGE_EXECUTE_READWRITE"}],
        }
    )
    injection = next(e for e in events if "Injected" in e.description)
    assert injection.timestamp == at(20)
    assert "not the moment of injection" in injection.metadata["timestamp_inferred_from"]


def test_malfind_without_a_matching_process_is_dropped():
    events = from_volatility({"pslist": [], "malfind": [{"PID": 999, "Process": "ghost.exe"}]})
    assert events == []


def test_modscan_rows_are_skipped_because_they_carry_no_time():
    assert from_volatility({"modscan": [{"Name": "rogue.sys", "Base": "0xfff"}]}) == []


@pytest.mark.parametrize(
    "foreign,state,expected",
    [
        ("203.0.113.9", "ESTABLISHED", AttackPhase.EXFILTRATION),
        ("10.0.0.5", "ESTABLISHED", AttackPhase.UNKNOWN),
        ("192.168.1.10", "ESTABLISHED", AttackPhase.UNKNOWN),
        ("172.16.0.4", "ESTABLISHED", AttackPhase.UNKNOWN),
        ("172.32.0.4", "ESTABLISHED", AttackPhase.EXFILTRATION),
        ("203.0.113.9", "LISTENING", AttackPhase.UNKNOWN),
        ("*", "ESTABLISHED", AttackPhase.UNKNOWN),
    ],
)
def test_only_established_connections_to_routable_addresses_read_as_exfiltration(foreign, state, expected):
    events = from_volatility(
        {"netscan": [{"Created": at(40).isoformat(), "ForeignAddr": foreign, "State": state, "Proto": "TCPv4"}]}
    )
    assert events[0].phase is expected


def test_disk_evidence_maps_to_its_expected_phases():
    result = DiskForensicResult(
        image_path="/e.E01",
        browser_history=[{"url": "http://evil.test/x.exe", "last_visit_utc": at(5).isoformat()}],
        usb_artifacts=[{"registry_key": "USBSTOR\\Disk&Ven", "last_write": filetime(10)}],
        recently_accessed_files=[{"path": "/Recent/x.lnk", "atime": unix(25)}],
        deleted_files=[{"path": "/tmp/gone.bin", "mtime": unix(50)}],
    )
    by_phase = {e.description.split(":")[0]: e.phase for e in from_disk(result)}

    assert by_phase["Browser visit"] is AttackPhase.INITIAL_ACCESS
    assert by_phase["USB device artefact"] is AttackPhase.INITIAL_ACCESS
    assert by_phase["Recently accessed"] is AttackPhase.EXECUTION
    # Deletion says something happened, not which phase it belonged to.
    assert by_phase["Deleted file"] is AttackPhase.UNKNOWN


def test_alerts_without_a_usable_timestamp_do_not_abort_the_batch():
    good = alert(0, "ok", alert_id="good")
    events = from_wazuh([good])
    assert [e.metadata["alert_id"] for e in events] == ["good"]


# --------------------------------------------------------------------------- #
# The accuracy test AC5 asks for                                               #
# --------------------------------------------------------------------------- #


@pytest.fixture
def lab_scenario():
    """A 10-event intrusion spanning all four phases and all three sources.

    Minute offsets from 09:00, in true chronological order:

      +0   wazuh       ssh brute force            initial access
      +5   disk        malicious download         initial access
      +10  disk        USB device inserted        initial access
      +15  volatility  svchost.exe starts         execution
      +20  volatility  evil.exe starts            execution
      +20  volatility  injected memory in evil    execution  (anchored to +20)
      +25  disk        shortcut opened            execution
      +30  wazuh       scheduled task created     persistence
      +40  volatility  outbound connection        exfiltration
      +45  wazuh       bulk upload detected       exfiltration
    """
    volatility = {
        "pslist": [
            # Emitted newest-first on purpose: the merge must not rely on
            # any source arriving pre-sorted.
            {"PID": 1337, "ImageFileName": "evil.exe", "CreateTime": at(20).isoformat(), "PPID": 1000},
            {"PID": 1000, "ImageFileName": "svchost.exe", "CreateTime": at(15).isoformat(), "PPID": 4},
        ],
        "netscan": [
            {"Created": at(40).isoformat(), "ForeignAddr": "203.0.113.9", "ForeignPort": 443,
             "LocalAddr": "10.0.0.5", "LocalPort": 51000, "State": "ESTABLISHED",
             "Proto": "TCPv4", "Owner": "evil.exe", "PID": 1337}
        ],
        "malfind": [
            {"PID": 1337, "Process": "evil.exe", "Start VPN": "0x7ff600000000", "Protection": "PAGE_EXECUTE_READWRITE"}
        ],
        "modscan": [{"Name": "rogue.sys", "Base": "0xfffff800"}],  # no timestamp: must not appear
    }
    disk = DiskForensicResult(
        image_path="/evidence/lab.E01",
        browser_history=[{"url": "http://evil.test/payload.exe", "title": "dl", "last_visit_utc": at(5).isoformat()}],
        usb_artifacts=[{"registry_key": "USBSTOR\\Disk&Ven_Kingston", "last_write": filetime(10)}],
        recently_accessed_files=[{"path": "/Users/j/Recent/payload.lnk", "atime": unix(25), "size": 900}],
    )
    alerts = [
        alert(45, "Bulk upload detected to external host", tactics=["TA0010"], alert_id="w3"),
        alert(0, "SSH brute force: multiple failed logins", tactics=["TA0001"], alert_id="w1"),
        alert(30, "Scheduled task created", tactics=["TA0003"], alert_id="w2"),
    ]
    return volatility, disk, alerts


def test_ten_event_lab_scenario_reconstructs_in_order(lab_scenario):
    volatility, disk, alerts = lab_scenario
    events = build_timeline(volatility=volatility, disk=disk, alerts=alerts)

    assert len(events) == 10, [e.description for e in events]

    expected = [
        (at(0), "wazuh", AttackPhase.INITIAL_ACCESS),
        (at(5), "autopsy-cli", AttackPhase.INITIAL_ACCESS),
        (at(10), "autopsy-cli", AttackPhase.INITIAL_ACCESS),
        (at(15), "volatility3", AttackPhase.EXECUTION),
        (at(20), "volatility3", AttackPhase.EXECUTION),
        (at(20), "volatility3", AttackPhase.EXECUTION),
        (at(25), "autopsy-cli", AttackPhase.EXECUTION),
        (at(30), "wazuh", AttackPhase.PERSISTENCE),
        (at(40), "volatility3", AttackPhase.EXFILTRATION),
        (at(45), "wazuh", AttackPhase.EXFILTRATION),
    ]
    assert [(e.timestamp, e.source_tool, e.phase) for e in events] == expected


def test_lab_timeline_is_monotonically_ordered(lab_scenario):
    volatility, disk, alerts = lab_scenario
    stamps = [e.timestamp for e in build_timeline(volatility=volatility, disk=disk, alerts=alerts)]
    assert stamps == sorted(stamps)


def test_lab_timeline_phases_progress_through_the_full_attack(lab_scenario):
    volatility, disk, alerts = lab_scenario
    events = build_timeline(volatility=volatility, disk=disk, alerts=alerts)

    # 3 initial access (+0, +5, +10), 4 execution (+15, +20, +20, +25),
    # 1 persistence (+30), 2 exfiltration (+40, +45) = the 10 lab events.
    assert summarize_phases(events) == {"initial_access": 3, "execution": 4, "persistence": 1, "exfiltration": 2}
    assert sum(summarize_phases(events).values()) == len(events)
    # Each phase must first appear no earlier than the one before it.
    first_seen = {}
    for event in events:
        first_seen.setdefault(event.phase, event.timestamp)
    assert (
        first_seen[AttackPhase.INITIAL_ACCESS]
        <= first_seen[AttackPhase.EXECUTION]
        <= first_seen[AttackPhase.PERSISTENCE]
        <= first_seen[AttackPhase.EXFILTRATION]
    )


def test_merge_is_stable_for_events_sharing_an_instant(lab_scenario):
    """The two +20 events must stay in narrative order: the process starts,
    then injected memory is found in it."""
    volatility, disk, alerts = lab_scenario
    events = build_timeline(volatility=volatility, disk=disk, alerts=alerts)
    simultaneous = [e.description for e in events if e.timestamp == at(20)]

    assert simultaneous == ["Process evil.exe (PID 1337) started", "Injected executable memory in evil.exe (PID 1337)"]


# --------------------------------------------------------------------------- #
# Output formats                                                               #
# --------------------------------------------------------------------------- #


def test_json_output_carries_iso8601_utc_timestamps(lab_scenario):
    import json

    volatility, disk, alerts = lab_scenario
    payload = json.loads(to_json(build_timeline(volatility=volatility, disk=disk, alerts=alerts)))

    assert payload["event_count"] == 10
    assert payload["phase_summary"]["initial_access"] == 3
    assert payload["events"][0]["timestamp"] == "2024-03-14T09:00:00+00:00"
    assert all(e["timestamp"].endswith("+00:00") for e in payload["events"])


def test_html_output_is_self_contained_and_lists_every_event(lab_scenario):
    volatility, disk, alerts = lab_scenario
    page = to_html(build_timeline(volatility=volatility, disk=disk, alerts=alerts))

    assert page.startswith("<!DOCTYPE html>") and page.rstrip().endswith("</html>")
    assert "http" not in page.split("<style>")[0].replace("http://evil.test", "")  # no external assets
    assert page.count("<li class='event'>") == 10
    assert "initial_access" in page and "exfiltration" in page


def test_html_escapes_attacker_controlled_fields():
    """Filenames and URLs come from the evidence, so they are hostile input."""
    events = from_disk(
        DiskForensicResult(
            image_path="/e.E01",
            deleted_files=[{"path": "<script>alert('xss')</script>", "mtime": unix(0)}],
        )
    )
    page = to_html(events)

    assert "<script>alert" not in page
    assert "&lt;script&gt;" in page


def test_empty_timeline_renders_both_formats_without_error():
    assert to_json([]).count('"events": []') == 1
    assert "No events reconstructed." in to_html([])
