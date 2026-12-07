"""Unit tests for the Phase 2.5 detectors, with small hand-made packets.

Each test checks the exact threshold from config/rules.yaml ("more than N"),
a harmless look-alike that must NOT alert, and what the alert reports.
"""
from layerguard.detectors.arp_scan import ArpScanDetector
from layerguard.detectors.arp_spoof import ArpSpoofDetector
from layerguard.detectors.dns_tunnel import DnsTunnelDetector, label_entropy
from layerguard.detectors.icmp_flood import IcmpFloodDetector
from layerguard.detectors.mac_flood import MacFloodDetector
from layerguard.detectors.ping_sweep import PingSweepDetector
from layerguard.detectors.smurf import SmurfDetector
from layerguard.detectors.stealth_scan import StealthScanDetector, scan_type
from layerguard.detectors.web_attack import WebAttackDetector, normalise
from layerguard.packet_reader import PacketInfo


def ping(t, src, dst, icmp_type=8, dst_mac="02:00:00:00:00:10", src_mac="02:00:00:00:00:99"):
    return PacketInfo(timestamp=t, src_ip=src, dst_ip=dst, protocol="ICMP", icmp_type=icmp_type,
                      src_mac=src_mac, dst_mac=dst_mac)


def arp_request(t, mac, ip, asked_for):
    return PacketInfo(timestamp=t, protocol="ARP", arp_op=1, src_mac=mac, arp_src_mac=mac,
                      arp_src_ip=ip, arp_dst_ip=asked_for)


def run(detector, packets):
    alerts = []
    for p in packets:
        alerts += detector.process(p)
    return alerts


# ---- Data Link: ARP spoofing regression (found while building the 7-minute mixed.pcap) ----
def test_genuine_owner_is_not_accused_after_its_old_claims_age_out(config):
    """Owner claims at t=0, attacker at t=20, owner again at t=310 (window 300 s).
    At t=310 the owner's t=0 claim has left the window, so the attacker's claim is the
    oldest one left. The owner must still be recognised as the owner."""
    d = ArpSpoofDetector(config["arp_spoof"])
    owner, attacker = "02:00:00:00:00:01", "de:ad:be:ef:00:66"

    def claim(t, mac):
        return PacketInfo(timestamp=t, protocol="ARP", arp_op=2, arp_src_ip="192.168.1.1",
                          arp_src_mac=mac)
    assert d.process(claim(0, owner)) == []
    assert [a.source_mac for a in d.process(claim(20, attacker))] == [attacker]
    assert d.process(claim(310, owner)) == []


# ---- Data Link: MAC flooding ------------------------------------------------------------
def test_mac_flood_more_than_50_new_macs(config):
    d = MacFloodDetector(config["mac_flood"])
    frames = [PacketInfo(timestamp=i * 0.01, src_mac=f"de:ad:00:00:00:{i:02x}") for i in range(51)]
    alerts = run(d, frames)
    assert len(alerts) == 1 and alerts[0].count == 51         # fired on the 51st MAC only
    assert alerts[0].source_ip is None and alerts[0].source_mac is None


def test_mac_flood_ignores_many_frames_from_few_devices(config):
    d = MacFloodDetector(config["mac_flood"])
    frames = [PacketInfo(timestamp=i * 0.001, src_mac=f"02:00:00:00:00:{i % 40:02x}")
              for i in range(5000)]                            # busy, but only 40 devices
    assert run(d, frames) == []


# ---- Data Link: ARP scan ------------------------------------------------------------------
def test_arp_scan_more_than_20_addresses(config):
    d = ArpScanDetector(config["arp_scan"])
    mac = "de:ad:be:ef:00:68"
    alerts = run(d, [arp_request(i * 0.01, mac, "192.168.1.68", f"192.168.1.{i + 1}")
                     for i in range(21)])
    assert len(alerts) == 1
    assert (alerts[0].source_mac, alerts[0].source_ip, alerts[0].target) == (
        mac, "192.168.1.68", "192.168.1.0/24")


def test_arp_scan_ignores_repeated_and_gratuitous_requests(config):
    d = ArpScanDetector(config["arp_scan"])
    mac = "02:00:00:00:00:20"
    packets = [arp_request(i, mac, "192.168.1.20", "192.168.1.1") for i in range(50)]   # same IP
    packets += [arp_request(60 + i, mac, "192.168.1.20", "192.168.1.20") for i in range(50)]
    assert run(d, packets) == []


# ---- Network: ping sweep ----------------------------------------------------------------
def test_ping_sweep_more_than_10_hosts(config):
    d = PingSweepDetector(config["ping_sweep"])
    alerts = run(d, [ping(i * 0.1, "10.0.0.7", f"10.10.0.{i + 1}") for i in range(11)])
    assert len(alerts) == 1 and alerts[0].count == 11 and alerts[0].target == "10.10.0.0/24"
    assert "pinged 11 different computers" in alerts[0].explanation


def test_echo_replies_are_not_a_sweep(config):
    d = PingSweepDetector(config["ping_sweep"])
    # a server answering 30 different clients sends 30 echo REPLIES (type 0)
    assert run(d, [ping(i * 0.1, "10.0.0.1", f"10.10.0.{i + 1}", icmp_type=0)
                   for i in range(30)]) == []


# ---- Network: ICMP flood ----------------------------------------------------------------
def test_icmp_flood_more_than_50_pings_in_5_seconds(config):
    d = IcmpFloodDetector(config["icmp_flood"])
    alerts = run(d, [ping(i * 0.01, "10.0.0.7", "10.0.0.1") for i in range(51)])
    assert len(alerts) == 1 and alerts[0].source_ip == "10.0.0.7"


def test_normal_ping_is_not_a_flood(config):
    d = IcmpFloodDetector(config["icmp_flood"])
    assert run(d, [ping(i * 1.0, "10.0.0.7", "10.0.0.1") for i in range(300)]) == []


# ---- Network: Smurf ---------------------------------------------------------------------
def test_smurf_more_than_2_broadcast_pings(config):
    d = SmurfDetector(config["smurf"])
    attacker_mac = "de:ad:be:ef:00:73"
    pings = [ping(i * 0.5, "192.168.1.21", "192.168.1.255", src_mac=attacker_mac,
                  dst_mac="ff:ff:ff:ff:ff:ff") for i in range(3)]
    alerts = run(d, pings)
    assert len(alerts) == 1
    assert (alerts[0].target, alerts[0].source_mac, alerts[0].source_ip) == (
        "192.168.1.21", attacker_mac, None)


def test_pings_to_ordinary_addresses_are_not_smurf(config):
    d = SmurfDetector(config["smurf"])
    # even if the frame goes to the broadcast MAC, an ordinary destination IP can't amplify
    assert run(d, [ping(i, "192.168.1.21", "192.168.1.10", dst_mac="ff:ff:ff:ff:ff:ff")
                   for i in range(20)]) == []


# ---- Transport: stealth scan --------------------------------------------------------------
def test_scan_types():
    assert scan_type("") == "NULL" and scan_type("F") == "FIN" and scan_type("FPU") == "Xmas"
    for normal in ("S", "SA", "A", "PA", "FA", "R", "RA"):
        assert scan_type(normal) is None


def test_stealth_scan_reports_the_types_seen(config):
    d = StealthScanDetector(config["stealth_scan"])
    packets = [PacketInfo(timestamp=i * 0.1, src_ip="10.0.0.7", dst_ip="10.0.0.1",
                          protocol="TCP", src_port=5000, dst_port=i + 1, tcp_flags=flags)
               for i, flags in enumerate(["", "", "F", "F", "FPU", "FPU"])]
    alerts = run(d, packets)
    assert len(alerts) == 1 and alerts[0].count == 6        # more than 5
    assert "(NULL, FIN, Xmas scan)" in alerts[0].explanation


def test_normal_connection_closes_are_not_stealth_scans(config):
    d = StealthScanDetector(config["stealth_scan"])
    packets = [PacketInfo(timestamp=i * 0.1, src_ip="10.0.0.7", dst_ip="10.0.0.1",
                          protocol="TCP", src_port=5000 + i, dst_port=443, tcp_flags="FA")
               for i in range(100)]
    assert run(d, packets) == []


# ---- Application: DNS tunneling -------------------------------------------------------------
def dns(t, name, src="10.0.0.7"):
    return PacketInfo(timestamp=t, src_ip=src, dst_ip="10.0.0.1", protocol="UDP",
                      src_port=40000, dst_port=53, dns_query=name)


def test_entropy_values():
    assert label_entropy("aaaa") == 0.0
    assert label_entropy("abcd") == 2.0


def test_dns_tunnel_more_than_5_suspicious_names(config):
    d = DnsTunnelDetector(config["dns_tunnel"])
    long_label = "a1" * 25                                  # 50 characters > 40
    alerts = run(d, [dns(i, f"{long_label}{i}.t.evil.example.test") for i in range(6)])
    assert len(alerts) == 1 and alerts[0].rule.startswith("dns_tunnel.suspicious_names")
    assert "evil" not in alerts[0].target and alerts[0].target == "10.0.0.1"


def test_dns_tunnel_query_rate(config):
    d = DnsTunnelDetector(config["dns_tunnel"])
    alerts = run(d, [dns(i * 0.5, f"host{i}.example.test") for i in range(101)])
    assert len(alerts) == 1 and alerts[0].rule.startswith("dns_tunnel.query_rate")


def test_long_cloud_names_are_not_suspicious(config):
    d = DnsTunnelDetector(config["dns_tunnel"])
    for name in ["my-load-balancer-1234567890.us-west-2.elb.cloudprovider.example.test",
                 "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.lambda-url.us-east-1.on.example.test",
                 "selector1-contoso-com._domainkey.contoso.onmicrosoft.example.test"]:
        assert d.why_suspicious(name) is None, name


# ---- Application: web attack ----------------------------------------------------------------
def http(t, request, dport=80):
    first = request.split("\r\n")[0].split(" ")
    return PacketInfo(timestamp=t, src_ip="10.0.0.7", dst_ip="10.0.0.1", protocol="TCP",
                      src_port=40000, dst_port=dport, tcp_flags="PA", http_method=first[0],
                      http_path=first[1], http_request=request)


def test_normalise_decodes_and_lowercases():
    assert normalise("/x?id=1%27+OR++1%3D1") == "/x?id=1' or 1=1"


def test_web_attack_reports_the_pattern(config):
    d = WebAttackDetector(config["web_attack"])
    alerts = d.process(http(0, "GET /p?id=1%27%20UNION%20SELECT%20pw HTTP/1.1\r\n\r\n"))
    assert len(alerts) == 1 and alerts[0].target == "10.0.0.1:80"
    assert "(SQL injection)" in alerts[0].explanation
    alerts = d.process(http(1, "GET /s?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\n\r\n",
                            dport=8080))
    assert "(cross-site scripting)" in alerts[0].explanation and alerts[0].target == "10.0.0.1:8080"


def test_harmless_words_are_not_web_attacks(config):
    d = WebAttackDetector(config["web_attack"])
    for request in ["GET /products?category=select-models HTTP/1.1\r\n\r\n",
                    "GET /search?q=union+station HTTP/1.1\r\n\r\n",
                    "GET /docs/javascript-tutorial.html HTTP/1.1\r\n\r\n",
                    "GET /blog/2026--year-in-review HTTP/1.1\r\n\r\n",
                    "GET /search?q=don%27t+or+won%27t HTTP/1.1\r\n\r\n",
                    "POST /contact HTTP/1.1\r\n\r\nmessage=please+select+a+time+--+thanks"]:
        assert d.process(http(0, request)) == [], request
