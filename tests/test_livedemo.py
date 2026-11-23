"""The live attack demo (livedemo/): safety checks, helper servers, and proof
that the exact packets it sends make LayerGuard raise the right alerts.

We can't send raw packets or capture live here (both need sudo). So we take the
packets the demo WOULD send, wrap them the way Linux delivers loopback traffic
to a capture program (an Ethernet header with all-zero MACs), and run them
through the real engine. What this can't test: how the Linux kernel reacts
(e.g. its RST answers); see docs/explanations/phase2_5.md.
"""
import os
import socket
import time

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from layerguard.detectors.web_attack import WebAttackDetector
from layerguard.engine import Engine
from layerguard.layers import ALL_ATTACKS
from layerguard.packet_reader import read_pcap
from livedemo import __main__ as demo
from livedemo import attacks as A
from livedemo.safety import RawSender, UnsafeAddress, check_address
from livedemo.servers import BusyServer, DnsSink, WebServer

ZERO_MAC = "00:00:00:00:00:00"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def detect(tmp_path, ip_packets, seconds):
    """Run IP packets, spread over `seconds` like send_paced(), through LayerGuard."""
    frames = []
    for n, packet in enumerate(ip_packets):
        frame = Ether(src=ZERO_MAC, dst=ZERO_MAC) / packet
        frame.time = 1000 + n * seconds / len(ip_packets)
        frames.append(frame)
    path = tmp_path / "lo.pcap"
    wrpcap(str(path), frames)
    from layerguard.config import load_config
    return Engine(load_config()).run(read_pcap(path))


# --- safety ---------------------------------------------------------------------
@pytest.mark.parametrize("ip", ["127.0.0.1", "127.0.0.30", "127.1.0.40", "127.255.255.254"])
def test_loopback_addresses_are_allowed(ip):
    assert check_address(ip) == ip


@pytest.mark.parametrize("ip", ["8.8.8.8", "192.168.1.1", "10.0.0.1", "172.16.0.1",
                                "128.0.0.1", "::1", "localhost", "",
                                "127.0.0.53", "127.0.0.54"])   # system DNS: forwards to the internet
def test_everything_else_is_refused(ip):
    with pytest.raises(UnsafeAddress):
        check_address(ip)


def test_sender_refuses_packets_that_leave_loopback():
    sender = RawSender(dry_run=True)
    with pytest.raises(UnsafeAddress):
        sender.send(IP(src="127.0.0.1", dst="8.8.8.8"))
    with pytest.raises(UnsafeAddress):
        sender.send(IP(src="192.168.1.5", dst="127.0.0.1"))       # forged non-loopback sender
    assert sender.sent == 0


def test_every_demo_packet_stays_on_loopback():
    sender = RawSender(dry_run=True)
    for packets in (A.ping_sweep_packets(), A.icmp_flood_packets(), A.syn_flood_packets(),
                    A.distributed_syn_packets(), A.stealth_packets()):
        for packet in packets:
            sender.send(packet)               # raises UnsafeAddress if anything is wrong
    assert sender.sent == 30 + 500 + 600 + 600 + 60


def test_demo_covers_all_12_attacks():
    live = {a.key for a in demo.LIVE_ATTACKS}
    replay_only = {"arp_spoof", "mac_flood", "arp_scan", "smurf"}
    assert [title for title, _, _ in demo.REPLAY_ONLY] == [
        "ARP spoofing", "MAC flooding", "ARP scan", "Smurf attack"]
    assert live | replay_only == set(ALL_ATTACKS) and not live & replay_only


@pytest.mark.skipif(os.geteuid() == 0, reason="the check is for normal users")
def test_without_sudo_the_demo_explains_the_command(capsys):
    assert demo.main(["--pause", "0"]) == 1
    assert "sudo .venv/bin/python -m livedemo" in capsys.readouterr().err


# --- the demo's packets trigger the right alerts ----------------------------------
def summary(alerts):
    return [(a.attack, a.source_ip, a.target) for a in alerts]


def test_live_ping_sweep(tmp_path):
    assert summary(detect(tmp_path, A.ping_sweep_packets(), 2)) == [
        ("ping_sweep", "127.0.0.1", "127.0.0.0/24")]


def test_live_icmp_flood(tmp_path):
    alerts = detect(tmp_path, A.icmp_flood_packets(), 5)
    assert summary(alerts) == [("icmp_flood", "127.0.0.1", "127.0.0.1")]
    assert alerts[0].count == 500            # each ping counted once, not twice


def test_live_syn_flood(tmp_path):
    alerts = detect(tmp_path, A.syn_flood_packets(), 5)
    assert summary(alerts) == [("syn_flood", "127.0.0.1", "127.0.0.1:9000")]
    assert alerts[0].rule.startswith("syn_flood.half_open")


def test_live_distributed_syn_flood(tmp_path):
    alerts = detect(tmp_path, A.distributed_syn_packets(), 5)
    assert summary(alerts) == [("syn_flood", None, "127.0.0.1:9000")]
    assert alerts[0].rule.startswith("syn_flood.distributed")


def test_live_stealth_scan(tmp_path):
    alerts = detect(tmp_path, A.stealth_packets(), 3)
    assert sorted(summary(alerts)) == [("port_scan", "127.0.0.1", "127.0.0.1"),
                                       ("stealth_scan", "127.0.0.1", "127.0.0.1")]
    stealth = next(a for a in alerts if a.attack == "stealth_scan")
    assert "NULL, FIN, Xmas" in stealth.explanation


def test_live_dns_tunnel(tmp_path):
    packets = [IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=40000, dport=53) / query
               for query in A.dns_tunnel_queries()]
    alerts = detect(tmp_path, packets, 12)
    assert summary(alerts) == [("dns_tunnel", "127.0.0.1", "127.0.0.1")]


def test_live_web_attack_requests_contain_patterns(config):
    detector = WebAttackDetector(config["web_attack"])
    for path in A.WEB_ATTACK_PATHS:
        assert detector.find_patterns(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"), path


# --- helper servers (real sockets on 127.0.0.1, no sudo needed) --------------------
def test_web_server_login_always_fails(monkeypatch):
    port = free_port()
    monkeypatch.setattr(A, "WEB_PORT", port)
    server = WebServer(port)
    try:
        assert A.http_request("POST", "/login", "username=a&password=b") == 401
        assert A.http_request("GET", "/products?id=1") == 200
    finally:
        server.stop()


def test_busy_server_silently_drops_new_syns():
    """The trick behind the live SYN flood: a full waiting queue drops SYNs
    without any answer, so handshakes stay half-open."""
    port = free_port()
    server = BusyServer(port)
    try:
        with socket.socket() as s:
            s.settimeout(1.0)
            with pytest.raises(socket.timeout):        # no SYN/ACK, no RST: just silence
                s.connect(("127.0.0.1", port))
    finally:
        server.stop()


def test_dns_sink_swallows_queries():
    port = free_port()
    sink = DnsSink(port)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for query in A.dns_tunnel_queries(3):
                s.sendto(query, ("127.0.0.1", port))
        for _ in range(20):
            if sink.received == 3:
                break
            time.sleep(0.05)
        assert sink.received == 3
    finally:
        sink.stop()
