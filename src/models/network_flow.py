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

    # IAT
    fwd_iat_mean: float = 0.0
    fwd_iat_std: float = 0.0
    fwd_iat_max: float = 0.0
    fwd_iat_min: float = 0.0
    bwd_iat_mean: float = 0.0
    bwd_iat_std: float = 0.0
    bwd_iat_max: float = 0.0
    bwd_iat_min: float = 0.0
    
    # Subflow
    subflow_fwd_packets: int = 0
    subflow_fwd_bytes: int = 0
    subflow_bwd_packets: int = 0
    subflow_bwd_bytes: int = 0
    
    # Bulk Rate
    fwd_avg_bytes_bulk: float = 0.0
    fwd_avg_packets_bulk: float = 0.0
    fwd_avg_bulk_rate: float = 0.0
    bwd_avg_bytes_bulk: float = 0.0
    bwd_avg_packets_bulk: float = 0.0
    bwd_avg_bulk_rate: float = 0.0
    
    # Window size
    init_win_bytes_fwd: int = 0
    init_win_bytes_bwd: int = 0
    
    # Active / Idle
    active_mean: float = 0.0
    active_std: float = 0.0
    active_max: float = 0.0
    active_min: float = 0.0
    idle_mean: float = 0.0
    idle_std: float = 0.0
    idle_max: float = 0.0
    idle_min: float = 0.0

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
        """CICIDS2017 feature values this flow can supply, keyed by canonical name.

        Delegates to :func:`src.detection.mapping.map_flow_to_cicids`, which is
        the single implementation of the flow -> CICIDS2017 mapping and also
        reports provenance and coverage.  Only features the flow actually
        supplies (plus registry-approved training constants) are returned;
        unavailable features are *absent*, not zero.

        Note: earlier versions keyed this dict with the raw CSV spellings
        (``" Destination Port"``), which never matched the trained checkpoint's
        column names, so every live flow reached the CNN fully zero-filled.
        """
        from src.detection.mapping import map_flow_to_cicids

        report = map_flow_to_cicids(self)
        return {name: float(value) for name, value in report.values.items() if value is not None}
