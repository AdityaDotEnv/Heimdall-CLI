"""PacketRecord — a single parsed packet from tshark's `-T fields` output.

This is an internal, transient representation consumed by FlowAssembler to
build NetworkFlow records; it isn't part of src/models since nothing outside
the capture layer should need it.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from dataclasses import dataclass
from typing import Optional

from src.models.network_flow import Protocol

# Field order tshark is invoked with — keep this in sync with the -e flags
# built in tshark_capture.py. Centralised here so the parser and the
# subprocess command builder can't silently drift apart.
TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.len",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.flags.push",
    "tcp.flags.urg",
    "tcp.window_size",
    "tcp.len",
    "udp.length",
]

# IANA protocol numbers tshark reports in ip.proto.
_PROTO_NUMBER = {"6": Protocol.TCP, "17": Protocol.UDP, "1": Protocol.ICMP}


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: Protocol
    src_port: int
    dst_port: int
    length: int
    tcp_window_size: int = 0
    payload_len: int = 0
    syn: bool = False
    ack: bool = False
    fin: bool = False
    rst: bool = False
    psh: bool = False
    urg: bool = False


def _int_or(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def _float_or(value: str, default: float = 0.0) -> float:
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


def _bool_flag(value: str) -> bool:
    # tshark renders boolean bit fields as "1"/"0" (or "0x1"/"0x0" depending
    # on -T fields display settings); treat anything nonzero as set.
    return value not in ("", "0", "0x0", "0x00")


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_tshark_line(line: str) -> Optional[PacketRecord]:
    """Parse one CSV line produced by `tshark -T fields -E separator=, -E quote=d`
    with the exact -e field order in TSHARK_FIELDS. Returns None for blank or
    unparseable lines (e.g. non-IP packets, which we don't build flows for).
    """
    line = line.strip("\n")
    if not line.strip():
        return None

    try:
        row = next(csv.reader(io.StringIO(line)))
    except csv.Error:
        return None

    if len(row) < len(TSHARK_FIELDS):
        row = row + [""] * (len(TSHARK_FIELDS) - len(row))

    values = dict(zip(TSHARK_FIELDS, row))

    src_ip = values["ip.src"]
    dst_ip = values["ip.dst"]
    if not src_ip or not dst_ip:
        return None  # non-IP traffic (ARP, etc.) — out of scope for flow records
    if not _looks_like_ip(src_ip) or not _looks_like_ip(dst_ip):
        return None  # malformed/unexpected line — don't build a flow from garbage

    protocol = _PROTO_NUMBER.get(values["ip.proto"], Protocol.OTHER)
    
    tcp_window_size = 0
    payload_len = 0

    if protocol == Protocol.TCP:
        src_port = _int_or(values["tcp.srcport"])
        dst_port = _int_or(values["tcp.dstport"])
        tcp_window_size = _int_or(values["tcp.window_size"])
        payload_len = _int_or(values["tcp.len"])
    elif protocol == Protocol.UDP:
        src_port = _int_or(values["udp.srcport"])
        dst_port = _int_or(values["udp.dstport"])
        # subtract 8 bytes for UDP header length if it includes it, though typically payload is udp.length - 8.
        # we can just use frame length minus headers, or udp.length which includes the 8 byte header.
        # to match tcp.len which is segment data length, we could subtract 8. For now just use udp.length.
        udp_len = _int_or(values["udp.length"])
        payload_len = max(0, udp_len - 8)
    else:
        src_port = 0
        dst_port = 0

    return PacketRecord(
        timestamp=_float_or(values["frame.time_epoch"]),
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        length=_int_or(values["frame.len"]),
        tcp_window_size=tcp_window_size,
        payload_len=payload_len,
        syn=_bool_flag(values["tcp.flags.syn"]),
        ack=_bool_flag(values["tcp.flags.ack"]),
        fin=_bool_flag(values["tcp.flags.fin"]),
        rst=_bool_flag(values["tcp.flags.reset"]),
        psh=_bool_flag(values["tcp.flags.push"]),
        urg=_bool_flag(values["tcp.flags.urg"]),
    )
