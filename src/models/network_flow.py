"""NetworkFlow model — a bidirectional flow record produced by the network
capture layer (src/network/), normalised into the feature schema the
CICIDS2017-trained CNN expects. See DESIGN.md's threat detection layer.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    OTHER = "other"


class NetworkFlow(BaseModel):
    """A single bidirectional network flow, aggregated from packets sharing
    the same 5-tuple (src/dst IP, src/dst port, protocol) within an idle
    timeout window — mirrors how CICFlowMeter derives flows for CICIDS2017.
    """

    id: str = Field(..., description="Flow ID: '<src_ip>:<src_port>-<dst_ip>:<dst_port>-<proto>-<start_ts>'")

    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    protocol: Protocol = Protocol.OTHER

    start_time: datetime
    end_time: datetime
    duration: float = Field(default=0.0, ge=0.0, description="Flow duration in seconds")

    fwd_packet_count: int = Field(default=0, description="Packets src -> dst")
    bwd_packet_count: int = Field(default=0, description="Packets dst -> src")
    fwd_byte_count: int = Field(default=0, description="Bytes src -> dst")
    bwd_byte_count: int = Field(default=0, description="Bytes dst -> src")

    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0

    interface: str | None = Field(default=None, description="Capture interface, e.g. 'lo', 'eth0'")
    source_pcap: str | None = Field(default=None, description="Set when produced from pcap replay, not live capture")

    captured_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def total_packets(self) -> int:
        return self.fwd_packet_count + self.bwd_packet_count

    @property
    def total_bytes(self) -> int:
        return self.fwd_byte_count + self.bwd_byte_count

    def to_cicids2017_features(self) -> dict[str, float]:
        """Map this flow onto a subset of the CICIDS2017 CSV column schema.

        CICIDS2017 has ~78 engineered columns (many derived from packet-level
        inter-arrival times and window sizes we don't currently capture from
        tshark's per-packet field export). This covers the columns directly
        derivable from an aggregated flow record; the CNN's input layer is
        expected to zero-fill or otherwise handle the remaining columns.
        Column names/leading spaces intentionally match the original
        CICIDS2017 CSV headers.
        """
        duration_micros = self.duration * 1_000_000
        return {
            " Destination Port": float(self.dst_port),
            " Flow Duration": duration_micros,
            " Total Fwd Packets": float(self.fwd_packet_count),
            " Total Backward Packets": float(self.bwd_packet_count),
            "Total Length of Fwd Packets": float(self.fwd_byte_count),
            " Total Length of Bwd Packets": float(self.bwd_byte_count),
            " Flow Packets/s": (self.total_packets / self.duration) if self.duration > 0 else 0.0,
            " Flow Bytes/s": (self.total_bytes / self.duration) if self.duration > 0 else 0.0,
            " SYN Flag Count": float(self.syn_count),
            " ACK Flag Count": float(self.ack_count),
            " FIN Flag Count": float(self.fin_count),
            " RST Flag Count": float(self.rst_count),
            " PSH Flag Count": float(self.psh_count),
            " URG Flag Count": float(self.urg_count),
        }
