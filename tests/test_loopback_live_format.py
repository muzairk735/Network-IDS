"""Live capture on the loopback interface `lo` (used by the live demo).

We can't run a real capture in the tests (it needs sudo), so we build packets in
exactly the form Scapy delivers them on Linux `lo`: an Ethernet header with
all-zero MAC addresses around 127.0.0.1 -> 127.0.0.1 traffic. The traffic copies
a connect scan (`nmap -sT 127.0.0.1`) against closed ports: SYN, answered by RST/ACK.
"""
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from layerguard.engine import Engine
from layerguard.packet_reader import read_pcap

ZERO_MAC = "00:00:00:00:00:00"


def loopback(t, sport, dport, flags):
    p = Ether(src=ZERO_MAC, dst=ZERO_MAC) / IP(src="127.0.0.1", dst="127.0.0.1") / \
        TCP(sport=sport, dport=dport, flags=flags)
    p.time = t
    return p


def test_local_connect_scan_on_loopback_is_detected(tmp_path, config):
    packets = []
    for i, port in enumerate(range(1, 101)):        # 100 ports in 0.1 s, like the bash loop
        sport = 40000 + i
        packets.append(loopback(1000 + i * 0.001, sport, port, "S"))
        packets.append(loopback(1000 + i * 0.001 + 0.0001, port, sport, "RA"))
    path = tmp_path / "lo.pcap"
    wrpcap(str(path), packets)
    alerts = Engine(config).run(read_pcap(path))
    assert [(a.attack, a.source_ip, a.target) for a in alerts] == [
        ("port_scan", "127.0.0.1", "127.0.0.1")]
    assert alerts[0].count == 100
