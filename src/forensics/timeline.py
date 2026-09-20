"""Reconstruct one chronological attack timeline from memory, disk and log evidence.

Three tools report time three different ways.  Volatility renders datetimes as
ISO strings, The Sleuth Kit reports Unix seconds, Chrome counts microseconds
from 1601 and the Windows registry counts 100-nanosecond intervals from the
same date.  Every value is converted to timezone-aware UTC at ingest, because a
timeline that silently mixes epochs is worse than no timeline at all.

Nothing here guesses an epoch from the magnitude of a number: callers name the
epoch, and an unparseable value is dropped rather than placed at a plausible
looking but wrong instant.
"""

from __future__ import annotations

import html
import json
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from src.models.alert import Alert
from src.models.disk_forensics import DiskForensicResult
from src.models.forensic_report import PHASE_ORDER, AttackPhase, TimelineEvent

# 1601-01-01 to 1970-01-01. Chrome and the Windows registry both count from
# the earlier date; they differ only in resolution.
EPOCH_1601_OFFSET_SECONDS = 11_644_473_600


class Epoch(str, Enum):
    """How a source encodes an instant, named by the caller rather than guessed."""

    UNIX = "unix"  # seconds since 1970-01-01
    UNIX_MICROSECONDS = "unix_us"  # microseconds since 1970-01-01 (Firefox)
    WEBKIT = "webkit"  # microseconds since 1601-01-01 (Chrome)
    FILETIME = "filetime"  # 100-nanosecond intervals since 1601-01-01 (Windows)


_EPOCH_DIVISORS: dict[Epoch, float] = {
    Epoch.UNIX: 1.0,
    Epoch.UNIX_MICROSECONDS: 1_000_000.0,
    Epoch.WEBKIT: 1_000_000.0,
    Epoch.FILETIME: 10_000_000.0,
}
_EPOCHS_FROM_1601 = {Epoch.WEBKIT, Epoch.FILETIME}

# MITRE ATT&CK tactic IDs Wazuh attaches to an alert. Using these is far more
# reliable than reading the rule text, so they are tried first.
_TACTIC_TO_PHASE: dict[str, AttackPhase] = {
    "TA0001": AttackPhase.INITIAL_ACCESS,
    "TA0002": AttackPhase.EXECUTION,
    "TA0003": AttackPhase.PERSISTENCE,
    "TA0010": AttackPhase.EXFILTRATION,
    "initialaccess": AttackPhase.INITIAL_ACCESS,
    "execution": AttackPhase.EXECUTION,
    "persistence": AttackPhase.PERSISTENCE,
    "exfiltration": AttackPhase.EXFILTRATION,
}

# Fallback only, for alerts carrying no tactic mapping. Ordered most specific
# first, since a rule description can legitimately match more than one.
_KEYWORD_TO_PHASE: tuple[tuple[tuple[str, ...], AttackPhase], ...] = (
    (("exfiltrat", "data transfer", "upload to", "large outbound"), AttackPhase.EXFILTRATION),
    (("persistence", "scheduled task", "run key", "autorun", "service install", "cron"), AttackPhase.PERSISTENCE),
    (("brute force", "phishing", "exploit", "initial access", "failed login", "ssh login"), AttackPhase.INITIAL_ACCESS),
    (("executed", "execution", "spawned", "powershell", "command shell", "process creation"), AttackPhase.EXECUTION),
)


def normalize_timestamp(value: Any, *, epoch: Epoch = Epoch.UNIX) -> datetime | None:
    """Convert one source timestamp to timezone-aware UTC, or None if unusable.

    A naive ``datetime`` is treated as UTC: both Volatility and The Sleuth Kit
    report UTC without attaching a zone.  Returning None for an unparseable
    value is deliberate -- dropping an event is recoverable, placing it at the
    wrong instant corrupts the narrative the timeline exists to tell.
    """
    if value is None or value == "":
        return None

    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            try:
                return normalize_timestamp(float(text), epoch=epoch)
            except ValueError:
                return None
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value <= 0:
        return None

    seconds = value / _EPOCH_DIVISORS[epoch]
    if epoch in _EPOCHS_FROM_1601:
        seconds -= EPOCH_1601_OFFSET_SECONDS
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def classify_alert_phase(alert: Alert) -> AttackPhase:
    """Attribute a Wazuh alert to a phase, preferring its MITRE tactics."""
    for tactic in alert.mitre_tactics:
        key = str(tactic).strip()
        phase = _TACTIC_TO_PHASE.get(key.upper()) or _TACTIC_TO_PHASE.get(
            key.lower().replace(" ", "").replace("_", "").replace("-", "")
        )
        if phase:
            return phase

    text = " ".join(filter(None, (alert.rule_description, alert.decoder, alert.raw_log))).lower()
    for keywords, phase in _KEYWORD_TO_PHASE:
        if any(keyword in text for keyword in keywords):
            return phase
    return AttackPhase.UNKNOWN


def from_wazuh(alerts: Iterable[Alert]) -> list[TimelineEvent]:
    """Turn SIEM alerts into timeline events."""
    events: list[TimelineEvent] = []
    for alert in alerts:
        timestamp = normalize_timestamp(alert.ts)
        if timestamp is None:
            continue
        description = alert.rule_description or f"Wazuh rule {alert.rule_id or 'unknown'} fired"
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=description,
                source_tool="wazuh",
                phase=classify_alert_phase(alert),
                metadata={
                    "alert_id": alert.id,
                    "rule_id": alert.rule_id,
                    "severity": alert.severity.value,
                    "agent_name": alert.agent_name,
                    "source_ip": alert.source_ip,
                    "mitre_tactics": list(alert.mitre_tactics),
                },
            )
        )
    return events


def from_volatility(plugin_results: dict[str, Sequence[dict[str, Any]]]) -> list[TimelineEvent]:
    """Turn Volatility plugin rows into timeline events.

    Only pslist and netscan carry timestamps of their own.  malfind findings
    are placed at the *host process's* start time, which is the closest
    defensible anchor -- the metadata records that the time is inferred, so a
    reader is never misled into treating it as the moment of injection.
    modscan rows carry no time at all and are skipped.
    """
    events: list[TimelineEvent] = []
    process_start: dict[Any, datetime] = {}

    for row in plugin_results.get("pslist", []):
        timestamp = normalize_timestamp(row.get("CreateTime"))
        if timestamp is None:
            continue
        pid, name = row.get("PID"), row.get("ImageFileName") or "unknown"
        process_start[pid] = timestamp
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=f"Process {name} (PID {pid}) started",
                source_tool="volatility3",
                phase=AttackPhase.EXECUTION,
                metadata={"pid": pid, "process": name, "ppid": row.get("PPID"), "plugin": "pslist"},
            )
        )

    for row in plugin_results.get("netscan", []):
        timestamp = normalize_timestamp(row.get("Created"))
        if timestamp is None:
            continue
        # netscan reports address and port as separate columns, so both are
        # needed to describe an endpoint an analyst can act on.
        foreign, state = row.get("ForeignAddr"), str(row.get("State") or "")
        local_endpoint = _endpoint(row.get("LocalAddr"), row.get("LocalPort"))
        foreign_endpoint = _endpoint(foreign, row.get("ForeignPort"))
        # An established connection to a routable address is the only netscan
        # row that evidences data actually leaving the host.
        phase = (
            AttackPhase.EXFILTRATION
            if state.upper() == "ESTABLISHED" and _is_routable(foreign)
            else AttackPhase.UNKNOWN
        )
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=(
                    f"{row.get('Proto') or 'Network'} connection {local_endpoint} -> "
                    f"{foreign_endpoint} ({state or 'unknown state'})"
                ),
                source_tool="volatility3",
                phase=phase,
                metadata={
                    "pid": row.get("PID"),
                    "process": row.get("Owner"),
                    "foreign_addr": foreign,
                    "foreign_port": row.get("ForeignPort"),
                    "state": state,
                    "plugin": "netscan",
                },
            )
        )

    for row in plugin_results.get("malfind", []):
        pid = row.get("PID")
        timestamp = process_start.get(pid)
        if timestamp is None:
            continue
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=f"Injected executable memory in {row.get('Process') or 'unknown'} (PID {pid})",
                source_tool="volatility3",
                phase=AttackPhase.EXECUTION,
                metadata={
                    "pid": pid,
                    "process": row.get("Process"),
                    "base_address": row.get("Start VPN"),
                    "protection": row.get("Protection"),
                    "plugin": "malfind",
                    "timestamp_inferred_from": "process start time, not the moment of injection",
                },
            )
        )

    return events


def from_disk(result: DiskForensicResult) -> list[TimelineEvent]:
    """Turn disk evidence into timeline events.

    Browser downloads and USB insertions are treated as initial access, and an
    opened shortcut as execution.  A deleted file stays UNKNOWN: deletion says
    something happened, not which phase it belonged to.
    """
    events: list[TimelineEvent] = []

    for record in result.browser_history:
        timestamp = normalize_timestamp(record.get("last_visit_utc")) or normalize_timestamp(
            record.get("last_visit"), epoch=Epoch.WEBKIT
        )
        if timestamp is None:
            continue
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=f"Browser visit: {record.get('url')}",
                source_tool="autopsy-cli",
                phase=AttackPhase.INITIAL_ACCESS,
                metadata={"url": record.get("url"), "title": record.get("title"), "source": record.get("source")},
            )
        )

    for record in result.recently_accessed_files:
        timestamp = normalize_timestamp(record.get("atime")) or normalize_timestamp(record.get("mtime"))
        if timestamp is None:
            continue
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=f"Recently accessed: {record.get('path')}",
                source_tool="autopsy-cli",
                phase=AttackPhase.EXECUTION,
                metadata={"path": record.get("path"), "size": record.get("size")},
            )
        )

    for record in result.usb_artifacts:
        timestamp = normalize_timestamp(record.get("last_write"), epoch=Epoch.FILETIME) or normalize_timestamp(
            record.get("timestamp")
        )
        if timestamp is None:
            continue
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=f"USB device artefact: {record.get('registry_key')}",
                source_tool="autopsy-cli",
                phase=AttackPhase.INITIAL_ACCESS,
                metadata={"registry_key": record.get("registry_key"), "source": record.get("source")},
            )
        )

    for record in result.deleted_files:
        timestamp = normalize_timestamp(record.get("mtime")) or normalize_timestamp(record.get("atime"))
        if timestamp is None:
            continue
        events.append(
            TimelineEvent(
                timestamp=timestamp,
                description=f"Deleted file: {record.get('path')}",
                source_tool="autopsy-cli",
                phase=AttackPhase.UNKNOWN,
                metadata={"path": record.get("path"), "size": record.get("size")},
            )
        )

    return events


def build_timeline(
    *,
    volatility: dict[str, Sequence[dict[str, Any]]] | None = None,
    disk: DiskForensicResult | None = None,
    alerts: Iterable[Alert] | None = None,
) -> list[TimelineEvent]:
    """Merge every available source into one chronologically ordered timeline.

    Sorting is by timestamp alone, so events that genuinely share an instant
    keep the order their sources were merged in -- Python's sort is stable.
    """
    events: list[TimelineEvent] = []
    if volatility:
        events.extend(from_volatility(volatility))
    if disk is not None:
        events.extend(from_disk(disk))
    if alerts:
        events.extend(from_wazuh(alerts))
    events.sort(key=lambda event: event.timestamp)
    return events


def summarize_phases(events: Sequence[TimelineEvent]) -> dict[str, int]:
    """Count events per phase, in lifecycle order, omitting phases with none."""
    counts = {phase.value: 0 for phase in PHASE_ORDER}
    for event in events:
        counts[event.phase.value] += 1
    return {phase: count for phase, count in counts.items() if count}


def to_json(events: Sequence[TimelineEvent], *, indent: int = 2) -> str:
    """Serialise the timeline as JSON with ISO-8601 UTC timestamps."""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "event_count": len(events),
        "phase_summary": summarize_phases(events),
        "events": [
            {
                "timestamp": event.timestamp.isoformat(),
                "description": event.description,
                "source_tool": event.source_tool,
                "phase": event.phase.value,
                "metadata": event.metadata,
            }
            for event in events
        ],
    }
    return json.dumps(payload, indent=indent, default=str)


_PHASE_COLOURS: dict[AttackPhase, str] = {
    AttackPhase.INITIAL_ACCESS: "#b45309",
    AttackPhase.EXECUTION: "#b91c1c",
    AttackPhase.PERSISTENCE: "#6d28d9",
    AttackPhase.EXFILTRATION: "#be123c",
    AttackPhase.UNKNOWN: "#64748b",
}


def to_html(events: Sequence[TimelineEvent], *, title: str = "Forensic Attack Timeline") -> str:
    """Render the timeline as one self-contained HTML page.

    Every value interpolated here came from a disk image, a memory capture or
    a log line, so all of it is attacker-controlled and every field is escaped.
    An unescaped filename containing markup would otherwise inject into the
    report an analyst opens.
    """
    rows: list[str] = []
    for event in events:
        colour = _PHASE_COLOURS.get(event.phase, _PHASE_COLOURS[AttackPhase.UNKNOWN])
        detail = ", ".join(f"{key}={value}" for key, value in sorted(event.metadata.items()) if value not in (None, "", []))
        rows.append(
            "<li class='event'>"
            f"<span class='time'>{html.escape(event.timestamp.isoformat())}</span>"
            f"<span class='phase' style='background:{colour}'>{html.escape(event.phase.value)}</span>"
            f"<span class='tool'>{html.escape(event.source_tool)}</span>"
            f"<div class='desc'>{html.escape(event.description)}</div>"
            f"<div class='meta'>{html.escape(detail)}</div>"
            "</li>"
        )

    summary = summarize_phases(events)
    chips = "".join(
        f"<span class='chip' style='background:{_PHASE_COLOURS.get(AttackPhase(phase), '#64748b')}'>"
        f"{html.escape(phase)}: {count}</span>"
        for phase, count in summary.items()
    )
    span = _describe_span(events)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:0;padding:2rem;background:#0f172a;color:#e2e8f0}}
 h1{{font-size:1.25rem;margin:0 0 .25rem}}
 .span{{color:#94a3b8;margin-bottom:1rem}}
 .chips{{margin-bottom:1.5rem}}
 .chip{{display:inline-block;padding:.15rem .6rem;border-radius:999px;margin-right:.4rem;font-size:.75rem;color:#fff}}
 ul{{list-style:none;padding:0;margin:0;border-left:2px solid #334155}}
 .event{{position:relative;padding:.6rem 0 .6rem 1.25rem}}
 .event::before{{content:'';position:absolute;left:-5px;top:1rem;width:8px;height:8px;border-radius:50%;background:#475569}}
 .time{{font-family:ui-monospace,monospace;color:#7dd3fc;margin-right:.5rem}}
 .phase{{display:inline-block;padding:.05rem .5rem;border-radius:999px;font-size:.7rem;color:#fff;margin-right:.4rem}}
 .tool{{color:#94a3b8;font-size:.75rem}}
 .desc{{margin-top:.2rem}}
 .meta{{color:#64748b;font-size:.75rem;word-break:break-all}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<div class="span">{html.escape(span)}</div>
<div class="chips">{chips}</div>
<ul>{''.join(rows)}</ul>
</body></html>"""


def _describe_span(events: Sequence[TimelineEvent]) -> str:
    if not events:
        return "No events reconstructed."
    first, last = events[0].timestamp, events[-1].timestamp
    return f"{len(events)} events from {first.isoformat()} to {last.isoformat()} (span {last - first or timedelta(0)})"


def _endpoint(address: Any, port: Any) -> str:
    """Join netscan's separate address and port columns for display."""
    text = str(address) if address not in (None, "") else "*"
    return f"{text}:{port}" if port not in (None, "") else text


def _is_routable(address: Any) -> bool:
    """True when an address looks like it leaves the host.

    Deliberately conservative string matching rather than ipaddress parsing:
    netscan renders wildcards and IPv6 forms that would raise, and a parse
    error must not be read as "this went to the internet".
    """
    text = str(address or "").strip()
    if not text or text in {"*", "::", "0.0.0.0"}:
        return False
    if text.startswith(("127.", "10.", "192.168.", "169.254.", "::1", "fe80:")):
        return False
    if text.startswith("172."):
        try:
            second = int(text.split(".")[1])
        except (IndexError, ValueError):
            return False
        return not 16 <= second <= 31
    return True
