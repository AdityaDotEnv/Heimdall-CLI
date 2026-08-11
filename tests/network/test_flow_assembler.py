from src.models.network_flow import Protocol
from src.network.flow_assembler import FlowAssembler
from src.network.packet import PacketRecord


def make_packet(
    ts,
    src_ip="10.0.0.1",
    dst_ip="10.0.0.2",
    src_port=51000,
    dst_port=443,
    protocol=Protocol.TCP,
    length=100,
    **flags,
) -> PacketRecord:
    return PacketRecord(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        **flags,
    )


def test_single_packet_does_not_close_a_flow():
    assembler = FlowAssembler(idle_timeout_seconds=60.0)
    closed = assembler.add_packet(make_packet(ts=0.0))
    assert closed is None


def test_forward_and_reverse_packets_merge_into_one_flow():
    assembler = FlowAssembler(idle_timeout_seconds=60.0)
    assembler.add_packet(make_packet(ts=0.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=51000, dst_port=443, length=100))
    assembler.add_packet(make_packet(ts=0.1, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=443, dst_port=51000, length=200))

    flows = assembler.close_all()
    assert len(flows) == 1
    flow = flows[0]
    assert flow.fwd_packet_count == 1
    assert flow.fwd_byte_count == 100
    assert flow.bwd_packet_count == 1
    assert flow.bwd_byte_count == 200
    # forward direction is whichever endpoint sent the first packet
    assert flow.src_ip == "10.0.0.1"
    assert flow.dst_ip == "10.0.0.2"


def test_different_ports_are_different_flows():
    assembler = FlowAssembler(idle_timeout_seconds=60.0)
    assembler.add_packet(make_packet(ts=0.0, dst_port=443))
    assembler.add_packet(make_packet(ts=0.1, dst_port=8443))

    flows = assembler.close_all()
    assert len(flows) == 2


def test_idle_timeout_closes_flow_and_starts_new_one():
    assembler = FlowAssembler(idle_timeout_seconds=10.0)
    assembler.add_packet(make_packet(ts=0.0, length=50))
    # arrives 11s later on same 5-tuple -> old flow should close
    closed = assembler.add_packet(make_packet(ts=11.0, length=75))

    assert closed is not None
    assert closed.fwd_packet_count == 1
    assert closed.fwd_byte_count == 50

    remaining = assembler.close_all()
    assert len(remaining) == 1
    assert remaining[0].fwd_byte_count == 75


def test_within_timeout_does_not_close():
    assembler = FlowAssembler(idle_timeout_seconds=10.0)
    assembler.add_packet(make_packet(ts=0.0))
    closed = assembler.add_packet(make_packet(ts=9.0))
    assert closed is None
    flows = assembler.close_all()
    assert len(flows) == 1
    assert flows[0].fwd_packet_count == 2


def test_flush_idle_closes_without_new_packet():
    assembler = FlowAssembler(idle_timeout_seconds=10.0)
    assembler.add_packet(make_packet(ts=0.0))

    assert assembler.flush_idle(now=5.0) == []  # not idle yet
    flushed = assembler.flush_idle(now=11.0)

    assert len(flushed) == 1
    assert assembler.close_all() == []  # already flushed, nothing left


def test_duration_and_timestamps():
    assembler = FlowAssembler(idle_timeout_seconds=60.0)
    assembler.add_packet(make_packet(ts=100.0))
    assembler.add_packet(make_packet(ts=105.5, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=443, dst_port=51000))

    flow = assembler.close_all()[0]
    assert flow.duration == 5.5
    assert flow.start_time.timestamp() == 100.0
    assert flow.end_time.timestamp() == 105.5


def test_flag_counts_accumulate_across_both_directions():
    assembler = FlowAssembler(idle_timeout_seconds=60.0)
    assembler.add_packet(make_packet(ts=0.0, syn=True))
    assembler.add_packet(
        make_packet(ts=0.1, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=443, dst_port=51000, syn=True, ack=True)
    )

    flow = assembler.close_all()[0]
    assert flow.syn_count == 2
    assert flow.ack_count == 1


def test_interface_and_source_pcap_are_tagged_on_flows():
    assembler = FlowAssembler(idle_timeout_seconds=60.0, interface="lo")
    assembler.add_packet(make_packet(ts=0.0))
    flow = assembler.close_all()[0]
    assert flow.interface == "lo"
    assert flow.source_pcap is None

    assembler2 = FlowAssembler(idle_timeout_seconds=60.0, source_pcap="capture.pcap")
    assembler2.add_packet(make_packet(ts=0.0))
    flow2 = assembler2.close_all()[0]
    assert flow2.source_pcap == "capture.pcap"


def test_close_all_clears_active_flows():
    assembler = FlowAssembler(idle_timeout_seconds=60.0)
    assembler.add_packet(make_packet(ts=0.0))
    assembler.close_all()
    assert assembler.close_all() == []
