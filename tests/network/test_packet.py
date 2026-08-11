from src.models.network_flow import Protocol
from src.network.packet import parse_tshark_line


def _csv_line(
    ts="1700000000.123456",
    src="192.168.1.5",
    dst="93.184.216.34",
    proto="6",
    tcp_sport="52344",
    tcp_dport="443",
    udp_sport="",
    udp_dport="",
    length="60",
    syn="0",
    ack="1",
    fin="0",
    rst="0",
    psh="0",
    urg="0",
) -> str:
    return ",".join([ts, src, dst, proto, tcp_sport, tcp_dport, udp_sport, udp_dport, length, syn, ack, fin, rst, psh, urg])


def test_parse_tcp_packet():
    pkt = parse_tshark_line(_csv_line())
    assert pkt is not None
    assert pkt.src_ip == "192.168.1.5"
    assert pkt.dst_ip == "93.184.216.34"
    assert pkt.protocol == Protocol.TCP
    assert pkt.src_port == 52344
    assert pkt.dst_port == 443
    assert pkt.length == 60
    assert pkt.ack is True
    assert pkt.syn is False


def test_parse_udp_packet_uses_udp_ports():
    line = _csv_line(proto="17", tcp_sport="", tcp_dport="", udp_sport="53", udp_dport="12345")
    pkt = parse_tshark_line(line)
    assert pkt.protocol == Protocol.UDP
    assert pkt.src_port == 53
    assert pkt.dst_port == 12345


def test_parse_icmp_packet_has_no_ports():
    line = _csv_line(proto="1", tcp_sport="", tcp_dport="")
    pkt = parse_tshark_line(line)
    assert pkt.protocol == Protocol.ICMP
    assert pkt.src_port == 0
    assert pkt.dst_port == 0


def test_parse_unknown_protocol_number_is_other():
    line = _csv_line(proto="47")  # GRE
    pkt = parse_tshark_line(line)
    assert pkt.protocol == Protocol.OTHER


def test_parse_skips_non_ip_lines():
    # ARP or other non-IP frames: ip.src / ip.dst come back empty.
    line = _csv_line(src="", dst="")
    assert parse_tshark_line(line) is None


def test_parse_blank_line_returns_none():
    assert parse_tshark_line("") is None
    assert parse_tshark_line("\n") is None


def test_parse_short_row_is_padded_not_dropped():
    # A row missing trailing (empty) columns should still parse.
    line = "1700000000.0,10.0.0.1,10.0.0.2,6,1234,80"
    pkt = parse_tshark_line(line)
    assert pkt is not None
    assert pkt.src_port == 1234
    assert pkt.dst_port == 80


def test_parse_flags_treat_nonzero_as_set():
    line = _csv_line(syn="1", ack="0x1", fin="0x0")
    pkt = parse_tshark_line(line)
    assert pkt.syn is True
    assert pkt.ack is True
    assert pkt.fin is False


def test_parse_bad_numeric_fields_default_to_zero():
    line = _csv_line(length="not-a-number", ts="also-not-a-number")
    pkt = parse_tshark_line(line)
    assert pkt.length == 0
    assert pkt.timestamp == 0.0
