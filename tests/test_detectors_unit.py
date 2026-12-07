"""Small hand-made packet sequences that check each rule's edge cases."""
from layerguard.detectors.arp_spoof import ArpSpoofDetector
from layerguard.detectors.brute_force import BruteForceDetector
from layerguard.detectors.port_scan import PortScanDetector
from layerguard.detectors.syn_flood import SynFloodDetector
from layerguard.packet_reader import PacketInfo


def arp(t, ip, mac):
    return PacketInfo(timestamp=t, src_mac=mac, protocol="ARP", arp_op=2,
                      arp_src_ip=ip, arp_src_mac=mac)


def tcp(t, src, sport, dst, dport, flags, **extra):
    return PacketInfo(timestamp=t, src_ip=src, dst_ip=dst, protocol="TCP",
                      src_port=sport, dst_port=dport, tcp_flags=flags, **extra)


# ---- ARP ---------------------------------------------------------------
def test_arp_conflict_alerts_on_the_newcomer_only(config):
    d = ArpSpoofDetector(config["arp_spoof"])
    assert d.process(arp(0, "192.168.1.1", "02:00:00:00:00:01")) == []
    alerts = d.process(arp(5, "192.168.1.1", "de:ad:be:ef:00:66"))
    assert len(alerts) == 1 and alerts[0].source_mac == "de:ad:be:ef:00:66"
    # the real owner speaking again must NOT be blamed
    assert d.process(arp(10, "192.168.1.1", "02:00:00:00:00:01")) == []


def test_arp_probes_from_0_0_0_0_are_ignored(config):
    d = ArpSpoofDetector(config["arp_spoof"])
    assert d.process(arp(0, "0.0.0.0", "02:00:00:00:00:30")) == []
    assert d.process(arp(1, "0.0.0.0", "02:00:00:00:00:31")) == []


def test_arp_trusted_binding(config):
    settings = dict(config["arp_spoof"], trusted_bindings={"192.168.1.1": "02:00:00:00:00:01"})
    d = ArpSpoofDetector(settings)
    # even if the attacker speaks FIRST, the trusted binding catches it
    alerts = d.process(arp(0, "192.168.1.1", "de:ad:be:ef:00:66"))
    assert len(alerts) == 1 and alerts[0].source_mac == "de:ad:be:ef:00:66"


# ---- Port scan -----------------------------------------------------------
def test_port_scan_threshold_is_more_than_15(config):
    d = PortScanDetector(config["port_scan"])
    fired = [d.process(tcp(i * 0.1, "10.0.0.7", 5000, "10.0.0.1", 1 + i, "S")) for i in range(16)]
    assert all(f == [] for f in fired[:15])          # 15 ports: still fine
    assert fired[15] and fired[15][0].attack == "port_scan"   # 16th port: alert


def test_port_scan_ignores_server_replies_to_many_client_ports(config):
    d = PortScanDetector(config["port_scan"])
    for i in range(100):     # server answering 100 different client ports (has ACK)
        assert d.process(tcp(i * 0.01, "10.0.0.1", 443, "10.0.0.7", 40000 + i, "PA")) == []


def test_port_scan_window_expires(config):
    d = PortScanDetector(config["port_scan"])
    # 30 ports, but spread over 300 s (one every 10 s): never 16 within 10 s
    for i in range(30):
        assert d.process(tcp(i * 10, "10.0.0.7", 5000, "10.0.0.1", 1 + i, "S")) == []


# ---- SYN flood -----------------------------------------------------------
def test_completed_handshakes_are_not_a_flood(config):
    d = SynFloodDetector(config["syn_flood"])
    for i in range(500):     # 500 connections in 1 s, each completed with ACK
        t = i * 0.002
        assert d.process(tcp(t, "10.0.0.5", 30000 + i, "10.0.0.1", 80, "S")) == []
        d.process(tcp(t + 0.001, "10.0.0.5", 30000 + i, "10.0.0.1", 80, "A"))


def test_unanswered_syns_are_a_flood(config):
    d = SynFloodDetector(config["syn_flood"])
    alerts = []
    for i in range(101):
        alerts += d.process(tcp(i * 0.01, "10.0.0.66", 30000 + i, "10.0.0.1", 80, "S"))
    assert len(alerts) == 1 and alerts[0].source_ip == "10.0.0.66"
    assert alerts[0].target == "10.0.0.1:80"


def test_spoofed_flood_names_no_single_attacker(config):
    """Every SYN from a different (fake) source IP: a DISTRIBUTED flood."""
    d = SynFloodDetector(config["syn_flood"])
    alerts = []
    for i in range(150):
        alerts += d.process(tcp(i * 0.01, f"10.9.{i // 250}.{i % 250}", 40000, "10.0.0.1", 80, "S"))
    assert alerts and alerts[0].source_ip is None
    assert alerts[0].rule.startswith("syn_flood.distributed")
    assert "distributed attack: 101 different senders" in alerts[0].explanation


def test_few_sources_none_dominant_is_not_called_distributed(config):
    """3 sources with 50 SYNs each: nobody sent half, but 3 < distributed_min_sources (10)."""
    d = SynFloodDetector(config["syn_flood"])
    alerts = []
    for i in range(150):
        alerts += d.process(tcp(i * 0.01, f"10.9.0.{i % 3}", 40000 + i, "10.0.0.1", 80, "S"))
    assert alerts and alerts[0].source_ip is None
    assert alerts[0].rule.startswith("syn_flood.half_open")
    assert "probably with fake addresses" in alerts[0].explanation


def test_distributed_flood_where_each_source_is_small(config):
    """30 sources x 5 SYNs: each source alone sends only 5 (harmless), together 150."""
    d = SynFloodDetector(config["syn_flood"])
    alerts = []
    for i in range(150):
        alerts += d.process(tcp(i * 0.01, f"10.9.0.{i % 30}", 40000 + i, "10.0.0.1", 80, "S"))
    assert alerts and alerts[0].rule.startswith("syn_flood.distributed")


# ---- Brute force ---------------------------------------------------------
def test_ssh_brute_force_threshold(config):
    d = BruteForceDetector(config["brute_force"])
    fired = [d.process(tcp(i * 2, "10.0.0.9", 40000 + i, "10.0.0.1", 22, "S")) for i in range(11)]
    assert all(f == [] for f in fired[:10]) and fired[10]


def http_login(d, t, port, status):
    """Client 10.0.0.9 POSTs /login, server answers `status`. Returns alerts."""
    d.process(tcp(t, "10.0.0.9", port, "10.0.0.1", 80, "PA", http_method="POST",
                  http_path="/login"))
    return d.process(tcp(t + 0.01, "10.0.0.1", 80, "10.0.0.9", port, "PA", http_status=status))


def test_http_successful_logins_are_not_counted(config):
    d = BruteForceDetector(config["brute_force"])
    for i in range(30):
        assert http_login(d, i, 40000 + i, 302) == []    # 302 = success redirect


def test_http_failed_logins_trigger(config):
    d = BruteForceDetector(config["brute_force"])
    fired = [http_login(d, i, 40000 + i, 401) for i in range(11)]
    assert all(f == [] for f in fired[:10])
    assert fired[10] and fired[10][0].source_ip == "10.0.0.9"
