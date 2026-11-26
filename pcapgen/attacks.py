"""The synthetic attacks (12 attack types, plus a distributed SYN flood).

Each function adds attack packets to a `Traffic` object and returns a list
of "ground truth" entries: the official answer of what attack happened,
who did it, to whom, and when. The tests compare LayerGuard's alerts
against these entries.

"Multiple hosts" are simulated simply by writing different (fake) source
addresses into the packets: private IPs and clearly fake MACs only.
"""
from urllib.parse import quote

from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.l2 import ARP, Ether

from layerguard.layers import (ARP_SCAN, ARP_SPOOF, BRUTE_FORCE, DNS_TUNNEL, ICMP_FLOOD,
                               LAYER_OF, MAC_FLOOD, PING_SWEEP, PORT_SCAN, SMURF,
                               STEALTH_SCAN, SYN_FLOOD, WEB_ATTACK)

from . import hosts
from .hosts import CLIENTS, NEW_DEVICES, ROUTER, SERVER
from .normal import HTTP_401, HTTP_OK, SSH_SERVER_BANNER, http_login_post
from .traffic import BROADCAST_MAC

# How LayerGuard can recognise the attacker of each attack type:
#   "ip"      by its IP address (the usual case)
#   "mac"     by its MAC only (ARP attacks; the Smurf attacker forges its IP)
#   "unknown" not at all: every packet carries a forged address
SEEN_AS = {ARP_SPOOF: "mac", SMURF: "mac", MAC_FLOOD: "unknown"}


def truth(attack, attacker, target, start, end, description, seen_as=None, **extra):
    seen_as = seen_as or SEEN_AS.get(attack, "ip")
    entry = {
        "attack": attack,
        "layer": LAYER_OF[attack],
        # the real machine behind the attack (for the report), and how an IDS can see it
        "attacker_ip": attacker.ip if attacker and seen_as == "ip" else None,
        "attacker_mac": attacker.mac if attacker and seen_as != "unknown" else None,
        "attacker_seen_as": seen_as,
        "target": target,
        "start": round(start, 6),
        "end": round(end, 6),
        "description": description,
    }
    entry.update(extra)
    return entry


def arp_spoof(tr, start: float):
    """Classic man-in-the-middle ARP poisoning.

    The attacker sends forged ARP replies every 2 seconds for 30 seconds:
      * to the victim:  "the ROUTER's IP (192.168.1.1) is at MY MAC"
      * to the router:  "the VICTIM's IP is at MY MAC"
    Both lies point traffic at the attacker's machine.
    """
    attacker, victim = hosts.ARP_ATTACKER, CLIENTS[0]
    # The attacker first behaves normally (asks for the router like anyone).
    tr.arp_request_reply(attacker, ROUTER, start - 5)
    times = [start + 2 * i for i in range(16)]  # 16 rounds over 30 seconds
    for t in times:
        tr.arp_reply(attacker.mac, ROUTER.ip, victim, t)          # lie to victim
        tr.arp_reply(attacker.mac, victim.ip, ROUTER, t + 0.001)  # lie to router
    return [
        truth(ARP_SPOOF, attacker, ROUTER.ip, times[0], times[-1],
              f"{attacker.mac} claims to be the router {ROUTER.ip} (told to {victim.ip})",
              real_mac=ROUTER.mac),
        truth(ARP_SPOOF, attacker, victim.ip, times[0] + 0.001, times[-1] + 0.001,
              f"{attacker.mac} claims to be the victim {victim.ip} (told to the router)",
              real_mac=victim.mac),
    ]


def port_scan(tr, start: float):
    """A fast "SYN scan" (like `nmap -sS`) of ports 1-1000 in about 5 seconds.

    Open ports (22, 80, 443) answer SYN/ACK and the scanner hangs up with RST;
    closed ports answer RST/ACK.
    """
    scanner, target = hosts.SCANNER, SERVER
    open_ports = {22, 80, 443}
    ports = list(range(1, 1001))
    tr.rng.shuffle(ports)            # scanners usually randomise the order
    sport = tr.ephemeral_port()      # nmap reuses one source port
    t = start
    for port in ports:
        seq = tr.syn_only(scanner, target, sport, port, t)
        tr.answer_syn(target, scanner, sport, port, seq, t + 0.0004, port in open_ports)
        if port in open_ports:       # the scanner hangs up at once
            tr.ip_packet(scanner, target, TCP(sport=sport, dport=port, flags="R", seq=seq + 1),
                         t + 0.0008)
        t += 0.005                   # 200 probes per second
    return [truth(PORT_SCAN, scanner, target.ip, start, t,
                  f"SYN scan of ports 1-1000 on {target.ip}", ports_scanned=len(ports))]


def syn_flood(tr, start: float):
    """1500 SYNs in 5 seconds to the web server's port 80, never completed.

    The server answers each with SYN/ACK and waits; the attacker never sends
    the final ACK, so the server's table of half-open connections fills up.
    """
    flooder, target, dport = hosts.FLOODER, SERVER, 80
    t = start
    count = 1500
    for _ in range(count):
        sport = tr.ephemeral_port()
        seq = tr.syn_only(flooder, target, sport, dport, t)
        tr.answer_syn(target, flooder, sport, dport, seq, t + 0.0003, port_open=True)
        t += 5.0 / count
    return [truth(SYN_FLOOD, flooder, f"{target.ip}:{dport}", start, t,
                  f"{count} half-open connections to {target.ip}:{dport} in 5 s",
                  syn_count=count)]


def brute_force(tr, start: float):
    """Two password-guessing attacks.

    * SSH:  30 new connections to port 22 in about 60 seconds, each one a
            login attempt (tools like Hydra open a new connection per guess).
    * HTTP: 25 POSTs to /login in about 50 seconds, all answered with
            "401 Unauthorized".
    """
    entries = []
    # --- SSH ---
    bruter, t = hosts.SSH_BRUTER, start
    first = t
    for _ in range(30):
        tr.tcp_session(bruter, SERVER, 22, t,
                       [(b"SSH-2.0-libssh_0.10.6\r\n", SSH_SERVER_BANNER),
                        (tr.rng.randbytes(400), tr.rng.randbytes(500)),
                        (tr.rng.randbytes(120), tr.rng.randbytes(60))])
        last = t
        t += 2.0
    entries.append(truth(BRUTE_FORCE, bruter, f"{SERVER.ip}:22", first, last + 0.1,
                         "30 SSH login attempts in 60 s", service="ssh", attempts=30))
    # --- HTTP login form ---
    bruter, t = hosts.WEB_BRUTER, start + 10
    first = t
    for k in range(25):
        tr.tcp_session(bruter, SERVER, 80, t,
                       [(http_login_post("admin", f"guess{k:03d}"), HTTP_401)])
        last = t
        t += 2.0
    entries.append(truth(BRUTE_FORCE, bruter, f"{SERVER.ip}:80", first, last + 0.1,
                         "25 failed web logins (POST /login -> 401) in 50 s",
                         service="http-login", attempts=25))
    return entries


# ===========================================================================
# Phase 2.5: eight new attacks + the distributed SYN flood
# ===========================================================================
def random_fake_mac(tr) -> str:
    """A made-up MAC starting with de:ad (the "locally invented" bit is set)."""
    return "de:ad:" + ":".join(f"{tr.rng.randint(0, 255):02x}" for _ in range(4))


def random_private_ip(tr, prefix="172.16.") -> str:
    return f"{prefix}{tr.rng.randint(0, 255)}.{tr.rng.randint(1, 254)}"


# --- L2 Data Link ------------------------------------------------------------
def mac_flood(tr, start: float):
    """Like the tool "macof": 2000 frames in 10 s, each with a NEW random source MAC
    (and random fake IPs/ports inside), to fill up the switch's MAC table."""
    count, seconds = 2000, 10.0
    t = start
    for _ in range(count):
        frame = (Ether(src=random_fake_mac(tr), dst=random_fake_mac(tr)) /
                 IP(src=random_private_ip(tr), dst=random_private_ip(tr)) /
                 TCP(sport=tr.rng.randint(1024, 65535), dport=tr.rng.randint(1, 65535),
                     flags="S", seq=tr.rng.randint(0, 2**31)))
        tr.add(frame, t)
        t += seconds / count
    return [truth(MAC_FLOOD, hosts.MAC_FLOODER, "switch MAC table", start, t,
                  f"{count} frames with random source MACs in {seconds:.0f} s",
                  frames=count)]


def arp_scan(tr, start: float):
    """Like "arp-scan --localnet": ask "who has 192.168.1.x?" for x = 1..254 in ~2.5 s.
    Only the devices that exist answer."""
    scanner = hosts.ARP_SCANNER
    existing = {h.ip: h for h in [ROUTER, SERVER] + CLIENTS + NEW_DEVICES}
    t = start
    for x in range(1, 255):
        ip = f"{hosts.LAN_PREFIX}{x}"
        tr.add(Ether(src=scanner.mac, dst=BROADCAST_MAC) /
               ARP(op=1, hwsrc=scanner.mac, psrc=scanner.ip, pdst=ip), t)
        if ip in existing:
            owner = existing[ip]
            tr.add(Ether(src=owner.mac, dst=scanner.mac) /
                   ARP(op=2, hwsrc=owner.mac, psrc=owner.ip, hwdst=scanner.mac,
                       pdst=scanner.ip), t + 0.0005)
        t += 0.01
    return [truth(ARP_SCAN, scanner, "192.168.1.0/24", start, t,
                  "ARP requests for all 254 addresses of 192.168.1.0/24 in 2.5 s",
                  addresses=254)]


# --- L3 Network ----------------------------------------------------------------
def ping_sweep(tr, start: float):
    """Like "nmap -sn 10.10.0.0/24" / "fping -g": one ping to every address of the
    pretend-internet network behind the router, 50 per second. The servers that
    exist answer. (On the LAN itself a scanner would use ARP instead: a computer
    can't send a ping to a LAN address that nobody claims. That is the ARP scan.)"""
    sweeper = hosts.PING_SWEEPER
    existing = {h.ip for _, h in hosts.WEBSITES} | {hosts.NTP_SERVER.ip}
    t = start
    for x in range(1, 255):
        ip = f"10.10.0.{x}"
        target = hosts.Host("swept", ip)          # remote: reached through the router
        tr.ip_packet(sweeper, target, ICMP(type=8, id=0x5eed, seq=x), t)
        if ip in existing:
            tr.ip_packet(target, sweeper, ICMP(type=0, id=0x5eed, seq=x), t + 0.004)
        t += 0.02
    return [truth(PING_SWEEP, sweeper, "10.10.0.0/24", start, t,
                  "pings to all 254 addresses of 10.10.0.0/24 in about 5 s", hosts=254)]


def icmp_flood(tr, start: float):
    """Like "ping -f": 1000 pings in 5 s at the server, which answers every one."""
    flooder, target = hosts.ICMP_FLOODER, SERVER
    count, seconds = 1000, 5.0
    t = start
    for seq in range(count):
        tr.ip_packet(flooder, target, ICMP(type=8, id=0xf100, seq=seq), t)
        tr.ip_packet(target, flooder, ICMP(type=0, id=0xf100, seq=seq), t + 0.0002)
        t += seconds / count
    return [truth(ICMP_FLOOD, flooder, target.ip, start, t,
                  f"{count} pings to {target.ip} in {seconds:.0f} s", pings=count)]


def smurf(tr, start: float):
    """20 pings to the broadcast address 192.168.1.255 in 10 s, with the VICTIM's IP
    as the forged sender. (Old, vulnerable) hosts all reply to the victim.
    The Ethernet frame still carries the attacker's real MAC."""
    attacker, victim = hosts.SMURF_ATTACKER, CLIENTS[1]
    responders = [ROUTER, SERVER] + [c for c in CLIENTS if c != victim]
    t = start
    for seq in range(20):
        tr.add(Ether(src=attacker.mac, dst=BROADCAST_MAC) /
               IP(src=victim.ip, dst=hosts.LAN_BROADCAST) / ICMP(type=8, id=0x5a5a, seq=seq), t)
        for k, host in enumerate(responders):
            tr.add(Ether(src=host.mac, dst=victim.mac) / IP(src=host.ip, dst=victim.ip) /
                   ICMP(type=0, id=0x5a5a, seq=seq), t + 0.001 * (k + 1))
        t += 0.5
    return [truth(SMURF, attacker, victim.ip, start, t,
                  f"20 broadcast pings to {hosts.LAN_BROADCAST} forged to come from "
                  f"{victim.ip}; {len(responders)} hosts reply to the victim",
                  broadcast_pings=20)]


# --- L4 Transport ----------------------------------------------------------------
def syn_flood_distributed(tr, start: float):
    """1500 SYNs in 5 s to the web server's port 80 from 60 different forged
    source IPs (25 each): no single sender looks like a flood on its own."""
    target, dport = SERVER, 80
    senders = sorted({f"{hosts.SPOOFED_PREFIX}{tr.rng.randint(0, 255)}.{tr.rng.randint(1, 254)}"
                      for _ in range(200)})[:60]
    plan = [ip for ip in senders for _ in range(25)]
    tr.rng.shuffle(plan)
    t = start
    for src_ip in plan:
        sport = tr.ephemeral_port()
        # spoofed senders are "on the internet", so frames come in via the router
        seq = tr.rng.randint(0, 2**31)
        tr.add(Ether(src=ROUTER.mac, dst=target.mac) / IP(src=src_ip, dst=target.ip) /
               TCP(sport=sport, dport=dport, flags="S", seq=seq), t)
        tr.add(Ether(src=target.mac, dst=ROUTER.mac) / IP(src=target.ip, dst=src_ip) /
               TCP(sport=dport, dport=sport, flags="SA", seq=tr.rng.randint(0, 2**31),
                   ack=seq + 1), t + 0.0003)
        t += 5.0 / len(plan)
    return [truth(SYN_FLOOD, None, f"{target.ip}:{dport}", start, t,
                  f"distributed SYN flood: {len(plan)} half-open connections to "
                  f"{target.ip}:{dport} from {len(senders)} forged sources (25 each) in 5 s",
                  seen_as="unknown", syn_count=len(plan), sources=len(senders))]


def stealth_scan(tr, start: float):
    """Like "nmap -sN", "-sF" and "-sX" one after the other: ports 1-30 of the server
    with NULL, then FIN, then Xmas probes. Closed ports answer RST/ACK, open ports
    (22) stay silent. These probes have no ACK flag, so the port scan rule (more
    than 15 ports) ALSO fires: a stealth scan is a port scan done sneakily."""
    scanner, target = hosts.STEALTH_SCANNER, SERVER
    open_ports = {22, 80, 443}
    sport = tr.ephemeral_port()
    t = start
    for flags in ("", "F", "FPU"):      # NULL, FIN, Xmas
        for port in range(1, 31):
            tr.ip_packet(scanner, target, TCP(sport=sport, dport=port, flags=flags), t)
            if port not in open_ports:
                # RFC 793: a RST answering a segment without ACK acknowledges
                # its sequence number + its length (a FIN counts as 1)
                tr.ip_packet(target, scanner, TCP(sport=port, dport=sport, flags="RA", seq=0,
                                                  ack=1 if "F" in flags else 0), t + 0.0004)
            t += 0.05
    return [
        truth(STEALTH_SCAN, scanner, target.ip, start, t,
              f"NULL, FIN and Xmas scans of ports 1-30 on {target.ip}", probes=90),
        truth(PORT_SCAN, scanner, target.ip, start, t,
              "(the same stealth scan, seen by the port scan rule: 30 ports)",
              ports_scanned=30),
    ]


# --- L7 Application ----------------------------------------------------------------
def dns_tunnel(tr, start: float):
    """Like iodine/dnscat2: 150 DNS queries in 60 s from one laptop, each name
    carrying ~80 characters of encoded data under the attacker's domain."""
    tunneler, dns_server = hosts.DNS_TUNNELER, ROUTER
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"          # base32, like iodine
    t = start
    for _ in range(150):
        data1 = "".join(tr.rng.choice(alphabet) for _ in range(52))
        data2 = "".join(tr.rng.choice(alphabet) for _ in range(30))
        tr.dns_lookup(tunneler, dns_server, f"{data1}.{data2}.t.tunnel.example.test",
                      "10.10.0.200", t)
        t += 0.4
    return [truth(DNS_TUNNEL, tunneler, dns_server.ip, start, t,
                  "150 DNS queries with ~85-character random names under "
                  "tunnel.example.test in 60 s", queries=150)]


WEB_ATTACK_REQUESTS = [
    # (path, why it is an attack)
    ("/products?id=" + quote("1' OR 1=1--"), "SQL injection: makes the WHERE clause always true"),
    ("/products?id=" + quote("1' UNION SELECT username, password FROM users--"),
     "SQL injection: reads another table"),
    ("/search?q=" + quote("<script>alert(document.cookie)</script>"), "XSS: script tag"),
    ("/profile?name=" + quote("<img src=x onerror=alert(1)>"), "XSS: event handler"),
    ("/redirect?url=" + quote("javascript:alert(1)"), "XSS: javascript: link"),
    ("/login?user=" + quote("admin'--"), "SQL injection: comments out the password check"),
]


def web_attack(tr, start: float):
    """Six HTTP requests carrying SQL injection and XSS, one every 3 s, from one
    laptop to the local web server. The patterns are URL-encoded, as a browser
    or attack tool would send them."""
    attacker = hosts.WEB_ATTACKER
    t = start
    for path, _ in WEB_ATTACK_REQUESTS:
        request = (f"GET {path} HTTP/1.1\r\nHost: server.lan\r\n"
                   f"User-Agent: sqlmap-like-test\r\n\r\n").encode()
        end = tr.tcp_session(attacker, SERVER, 80, t, [(request, HTTP_OK)])
        t += 3.0
    return [truth(WEB_ATTACK, attacker, f"{SERVER.ip}:80", start, end,
                  f"{len(WEB_ATTACK_REQUESTS)} HTTP requests with SQL injection and XSS "
                  f"patterns", requests=len(WEB_ATTACK_REQUESTS))]
