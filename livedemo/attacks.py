"""The attacks of the live demo: small, limited, and ONLY against 127.x.x.x.

Each attack is limited by a fixed number of packets and a fixed duration
(a few seconds), so nothing runs forever and the laptop is never overloaded.

"Multiple hosts" on loopback: Linux treats EVERY address 127.0.0.0 - 127.255.255.255
as "this computer". So 127.0.0.2, 127.0.0.30 or 127.1.0.7 all reach this same
machine, but LayerGuard sees them as different hosts. The ping sweep pings
127.0.0.1 ... 127.0.0.30, and the distributed SYN flood writes 40 different
forged ("spoofed") senders 127.1.0.1 ... 127.1.0.40 into its packets.

The functions named *_packets() only BUILD packets (with Scapy); the run_*()
functions send them. Keeping them apart lets the tests check, without sudo,
that exactly these packets make LayerGuard raise the right alert.
"""
import http.client
import random
import socket
import time
from urllib.parse import quote

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP

from .safety import check_address

ME = "127.0.0.1"
WEB_PORT, BUSY_PORT, DNS_PORT = 8080, 9000, 53


# ---------------------------------------------------------------------------
# Building packets
# ---------------------------------------------------------------------------
def ping_sweep_packets(hosts: int = 30):
    """One ping from 127.0.0.1 to each of 127.0.0.1 ... 127.0.0.<hosts>."""
    return [IP(src=ME, dst=f"127.0.0.{n}") / ICMP(type=8, id=0x1001, seq=n)
            for n in range(1, hosts + 1)]


def icmp_flood_packets(count: int = 500):
    """`count` pings to 127.0.0.1 (sent within 5 s = 100 per second)."""
    return [IP(src=ME, dst=ME) / ICMP(type=8, id=0x1002, seq=n) for n in range(count)]


def syn_flood_packets(count: int = 600, rng=None):
    """`count` SYNs from 127.0.0.1 (random source ports) to the busy server."""
    rng = rng or random.Random(1)
    return [IP(src=ME, dst=ME) / TCP(sport=rng.randint(20000, 60000), dport=BUSY_PORT,
                                     flags="S", seq=rng.randint(0, 2**31))
            for _ in range(count)]


def distributed_syn_packets(sources: int = 40, per_source: int = 15, rng=None):
    """SYNs to the busy server from `sources` forged senders 127.1.0.1, 127.1.0.2, ...
    Each sender sends only `per_source` (harmless alone); together they flood."""
    rng = rng or random.Random(2)
    plan = [f"127.1.0.{n}" for n in range(1, sources + 1) for _ in range(per_source)]
    rng.shuffle(plan)
    return [IP(src=src, dst=ME) / TCP(sport=rng.randint(20000, 60000), dport=BUSY_PORT,
                                      flags="S", seq=rng.randint(0, 2**31))
            for src in plan]


def stealth_packets(ports: int = 20):
    """NULL, then FIN, then Xmas probes to ports 1..<ports> of 127.0.0.1."""
    return [IP(src=ME, dst=ME) / TCP(sport=47000, dport=port, flags=flags)
            for flags in ("", "F", "FPU") for port in range(1, ports + 1)]


def dns_tunnel_queries(count: int = 120, rng=None):
    """`count` DNS queries (as bytes) whose names hide ~80 characters of "data"."""
    rng = rng or random.Random(3)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"          # base32, like iodine
    queries = []
    for n in range(count):
        data1 = "".join(rng.choice(alphabet) for _ in range(50))
        data2 = "".join(rng.choice(alphabet) for _ in range(30))
        name = f"{data1}.{data2}.t.tunnel.example.test"
        queries.append(bytes(DNS(id=n, rd=1, qd=DNSQR(qname=name))))
    return queries


WEB_ATTACK_PATHS = [
    "/products?id=" + quote("1' OR 1=1--"),
    "/products?id=" + quote("1' UNION SELECT username, password FROM users--"),
    "/search?q=" + quote("<script>alert(document.cookie)</script>"),
    "/profile?name=" + quote("<img src=x onerror=alert(1)>"),
    "/redirect?url=" + quote("javascript:alert(1)"),
]


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------
def send_paced(sender, packets, seconds: float) -> int:
    """Send the packets evenly spread over `seconds`. Returns how many were sent."""
    gap = seconds / max(len(packets), 1)
    start = time.monotonic()
    for n, packet in enumerate(packets):
        delay = start + n * gap - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        sender.send(packet)
    return len(packets)


def run_ping_sweep(ctx):
    return send_paced(ctx.sender, ping_sweep_packets(30), seconds=2)


def run_icmp_flood(ctx):
    return send_paced(ctx.sender, icmp_flood_packets(500), seconds=5)


def run_port_scan(ctx, ports: int = 200):
    """A "connect scan" like `nmap -sT -p 1-200 127.0.0.1`: try to open a normal
    connection to each port. Closed ports refuse at once (RST)."""
    check_address(ME)
    for port in range(1, ports + 1):
        with socket.socket() as s:
            s.settimeout(0.2)
            s.connect_ex((ME, port))
    return ports


def run_syn_flood(ctx):
    return send_paced(ctx.sender, syn_flood_packets(600), seconds=5)


def run_distributed_syn_flood(ctx):
    return send_paced(ctx.sender, distributed_syn_packets(40, 15), seconds=5)


def run_stealth_scan(ctx):
    return send_paced(ctx.sender, stealth_packets(20), seconds=3)


def http_request(method: str, path: str, body: str = "") -> int:
    """Send one HTTP request to the demo web server; returns the status code.
    (http.client talks straight to 127.0.0.1; it never uses a proxy.)"""
    check_address(ME)
    connection = http.client.HTTPConnection(ME, WEB_PORT, timeout=3)
    try:
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if body else {}
        connection.request(method, path, body=body.encode() or None, headers=headers)
        return connection.getresponse().status
    finally:
        connection.close()


def run_brute_force(ctx, attempts: int = 15):
    """15 password guesses against the demo login page, 0.3 s apart. All fail (401)."""
    for n in range(attempts):
        http_request("POST", "/login", f"username=admin&password=guess{n:03d}")
        time.sleep(0.3)
    return attempts


def run_dns_tunnel(ctx):
    """120 queries in 12 s to our DNS sink on 127.0.0.1:53 (never to a real resolver)."""
    check_address(ME)
    queries = dns_tunnel_queries(120)
    if ctx.dry_run:
        return len(queries)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for query in queries:
            s.sendto(query, (ME, DNS_PORT))
            time.sleep(0.1)
    return len(queries)


def run_web_attack(ctx):
    for path in WEB_ATTACK_PATHS:
        http_request("GET", path)
        time.sleep(0.5)
    return len(WEB_ATTACK_PATHS)
