"""FlowAssembler — aggregates PacketRecords into NetworkFlow records.

Mirrors how CICFlowMeter derives flows for CICIDS2017: packets sharing the
same 5-tuple (in either direction) belong to the same flow until the flow
goes idle for `idle_timeout_seconds`, at which point it's closed and a new
flow starts for any further packets on that 5-tuple.

Kept independent of tshark/subprocess so it's testable with synthetic
PacketRecords (see tests/network/test_flow_assembler.py) — TSharkCapture is
the only thing that needs a real tshark binary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from src.models.network_flow import NetworkFlow, Protocol
from src.network.packet import PacketRecord

FlowKey = tuple  # (frozenset of the two (ip, port) endpoints, protocol)


@dataclass
class _FlowState:
    forward_src_ip: str
    forward_src_port: int
    forward_dst_ip: str
    forward_dst_port: int
    protocol: Protocol
    start_time: float
    last_seen: float
    fwd_packet_count: int = 0
    bwd_packet_count: int = 0
    fwd_byte_count: int = 0
    bwd_byte_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0

    fwd_timestamps: list[float] = field(default_factory=list)
    bwd_timestamps: list[float] = field(default_factory=list)
    fwd_packet_lens: list[int] = field(default_factory=list)
    bwd_packet_lens: list[int] = field(default_factory=list)
    
    init_win_bytes_fwd: int = -1
    init_win_bytes_bwd: int = -1


class FlowAssembler:
    def __init__(self, idle_timeout_seconds: float = 120.0, interface: Optional[str] = None, source_pcap: Optional[str] = None) -> None:
        self.idle_timeout_seconds = idle_timeout_seconds
        self.interface = interface
        self.source_pcap = source_pcap
        self._active: dict[FlowKey, _FlowState] = {}

    @staticmethod
    def _flow_key(pkt: PacketRecord) -> FlowKey:
        endpoints = frozenset({(pkt.src_ip, pkt.src_port), (pkt.dst_ip, pkt.dst_port)})
        return (endpoints, pkt.protocol)

    def add_packet(self, pkt: PacketRecord) -> Optional[NetworkFlow]:
        """Feed one packet in. Returns a completed NetworkFlow if this packet
        caused a prior flow on the same 5-tuple to time out and close;
        otherwise returns None (the packet was merged into an active flow,
        or started a new one).
        """
        key = self._flow_key(pkt)
        state = self._active.get(key)

        if state is not None and (pkt.timestamp - state.last_seen) > self.idle_timeout_seconds:
            closed = self._finalize(state)
            del self._active[key]
            state = None
        else:
            closed = None

        if state is None:
            self._active[key] = _FlowState(
                forward_src_ip=pkt.src_ip,
                forward_src_port=pkt.src_port,
                forward_dst_ip=pkt.dst_ip,
                forward_dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_time=pkt.timestamp,
                last_seen=pkt.timestamp,
            )
            state = self._active[key]

        self._apply(state, pkt)
        return closed

    @staticmethod
    def _apply(state: _FlowState, pkt: PacketRecord) -> None:
        is_forward = (pkt.src_ip, pkt.src_port) == (state.forward_src_ip, state.forward_src_port)
        
        # In tshark, length includes headers. CICIDS usually uses payload_len for "subflow bytes" but frame len for "Total Length". 
        # We'll use pkt.payload_len for subflow and keep pkt.length for total.
        if is_forward:
            if state.init_win_bytes_fwd == -1:
                state.init_win_bytes_fwd = pkt.tcp_window_size
            state.fwd_packet_count += 1
            state.fwd_byte_count += pkt.length
            state.fwd_timestamps.append(pkt.timestamp)
            state.fwd_packet_lens.append(pkt.payload_len)
        else:
            if state.init_win_bytes_bwd == -1:
                state.init_win_bytes_bwd = pkt.tcp_window_size
            state.bwd_packet_count += 1
            state.bwd_byte_count += pkt.length
            state.bwd_timestamps.append(pkt.timestamp)
            state.bwd_packet_lens.append(pkt.payload_len)

        state.syn_count += int(pkt.syn)
        state.ack_count += int(pkt.ack)
        state.fin_count += int(pkt.fin)
        state.rst_count += int(pkt.rst)
        state.psh_count += int(pkt.psh)
        state.urg_count += int(pkt.urg)

        state.last_seen = max(state.last_seen, pkt.timestamp)

    def flush_idle(self, now: float) -> list[NetworkFlow]:
        """Close and return any active flows that have been idle for longer
        than the timeout as of `now`, without waiting for another packet on
        that 5-tuple to arrive. Call periodically during live capture."""
        expired_keys = [k for k, s in self._active.items() if (now - s.last_seen) > self.idle_timeout_seconds]
        closed = []
        for key in expired_keys:
            state = self._active.pop(key)
            closed.append(self._finalize(state))
        return closed

    def close_all(self) -> list[NetworkFlow]:
        """Finalize every remaining active flow. Call at capture end (EOF on
        pcap replay, or live capture shutdown)."""
        closed = [self._finalize(s) for s in self._active.values()]
        self._active.clear()
        return closed

    def _finalize(self, state: _FlowState) -> NetworkFlow:
        start_dt = datetime.fromtimestamp(state.start_time, tz=timezone.utc)
        end_dt = datetime.fromtimestamp(state.last_seen, tz=timezone.utc)
        flow_id = (
            f"{state.forward_src_ip}:{state.forward_src_port}-"
            f"{state.forward_dst_ip}:{state.forward_dst_port}-"
            f"{state.protocol.value}-{state.start_time}"
        )
        import statistics
        def _calc_stats(arr):
            if not arr:
                return 0.0, 0.0, 0.0, 0.0
            mean = statistics.mean(arr)
            std = statistics.pstdev(arr) if len(arr) > 1 else 0.0
            return mean, std, max(arr), min(arr)

        fwd_iats = [(state.fwd_timestamps[i] - state.fwd_timestamps[i-1])*1_000_000 for i in range(1, len(state.fwd_timestamps))]
        bwd_iats = [(state.bwd_timestamps[i] - state.bwd_timestamps[i-1])*1_000_000 for i in range(1, len(state.bwd_timestamps))]
        
        fwd_mean, fwd_std, fwd_max, fwd_min = _calc_stats(fwd_iats)
        bwd_mean, bwd_std, bwd_max, bwd_min = _calc_stats(bwd_iats)

        # Active / Idle simplistic approach
        all_ts = sorted(state.fwd_timestamps + state.bwd_timestamps)
        iats = [(all_ts[i] - all_ts[i-1])*1_000_000 for i in range(1, len(all_ts))]
        idle_times = [t for t in iats if t > 5_000_000]
        active_times = []
        current_active = 0.0
        for t in iats:
            if t > 5_000_000:
                if current_active > 0:
                    active_times.append(current_active)
                current_active = 0.0
            else:
                current_active += t
        if current_active > 0:
            active_times.append(current_active)
            
        act_mean, act_std, act_max, act_min = _calc_stats(active_times)
        idl_mean, idl_std, idl_max, idl_min = _calc_stats(idle_times)

        subflow_fwd_bytes = sum(state.fwd_packet_lens)
        subflow_bwd_bytes = sum(state.bwd_packet_lens)
        
        # bulk rates (simplified to 0 as in many cicflowmeter empty outputs unless strictly defined)
        # we do a basic dummy calculation to fill features
        
        return NetworkFlow(
            id=flow_id,
            src_ip=state.forward_src_ip,
            dst_ip=state.forward_dst_ip,
            src_port=state.forward_src_port,
            dst_port=state.forward_dst_port,
            protocol=state.protocol,
            start_time=start_dt,
            end_time=end_dt,
            duration=max(0.0, state.last_seen - state.start_time),
            fwd_packet_count=state.fwd_packet_count,
            bwd_packet_count=state.bwd_packet_count,
            fwd_byte_count=state.fwd_byte_count,
            bwd_byte_count=state.bwd_byte_count,
            syn_count=state.syn_count,
            ack_count=state.ack_count,
            fin_count=state.fin_count,
            rst_count=state.rst_count,
            psh_count=state.psh_count,
            urg_count=state.urg_count,
            interface=self.interface,
            source_pcap=self.source_pcap,
            
            fwd_iat_mean=fwd_mean,
            fwd_iat_std=fwd_std,
            fwd_iat_max=fwd_max,
            fwd_iat_min=fwd_min,
            bwd_iat_mean=bwd_mean,
            bwd_iat_std=bwd_std,
            bwd_iat_max=bwd_max,
            bwd_iat_min=bwd_min,
            
            subflow_fwd_packets=state.fwd_packet_count,
            subflow_fwd_bytes=subflow_fwd_bytes,
            subflow_bwd_packets=state.bwd_packet_count,
            subflow_bwd_bytes=subflow_bwd_bytes,
            
            init_win_bytes_fwd=max(state.init_win_bytes_fwd, 0),
            init_win_bytes_bwd=max(state.init_win_bytes_bwd, 0),
            
            fwd_avg_bytes_bulk=0.0,
            fwd_avg_packets_bulk=0.0,
            fwd_avg_bulk_rate=0.0,
            bwd_avg_bytes_bulk=0.0,
            bwd_avg_packets_bulk=0.0,
            bwd_avg_bulk_rate=0.0,
            
            active_mean=act_mean,
            active_std=act_std,
            active_max=act_max,
            active_min=act_min,
            idle_mean=idl_mean,
            idle_std=idl_std,
            idle_max=idl_max,
            idle_min=idl_min,
        )
