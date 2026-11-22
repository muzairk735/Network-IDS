from layerguard.packet_reader import parse_http_first_line, read_pcap


def test_parse_http_request_and_response():
    assert parse_http_first_line(b"POST /login HTTP/1.1\r\nHost: x\r\n\r\n") == ("POST", "/login", None)
    assert parse_http_first_line(b"HTTP/1.1 401 Unauthorized\r\n\r\n") == (None, None, 401)
    assert parse_http_first_line(b"\x16\x03\x01\x02\x00binary") == (None, None, None)
    assert parse_http_first_line(b"hello world") == (None, None, None)


def test_read_pcap_extracts_fields(generated):
    pcap_dir, _ = generated
    packets = list(read_pcap(pcap_dir / "brute_force.pcap"))
    protocols = {p.protocol for p in packets}
    assert {"ARP", "TCP", "UDP"} <= protocols
    syn = next(p for p in packets if p.is_connection_start)
    assert syn.src_ip and syn.dst_ip and syn.src_port and syn.dst_port and syn.src_mac
    arp = next(p for p in packets if p.protocol == "ARP")
    assert arp.arp_op in (1, 2) and arp.arp_src_ip and arp.arp_src_mac
    assert any(p.http_method == "POST" and p.http_path == "/login" for p in packets)
    assert any(p.http_status == 401 for p in packets)
    times = [p.timestamp for p in packets]
    assert times == sorted(times)
