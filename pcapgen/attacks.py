"""The four synthetic attacks.

Each function adds attack packets to a `Traffic` object and returns a list
of "ground truth" entries: the official answer of what attack happened,
who did it, to whom, and when. The tests compare LayerGuard's alerts
against these entries.
"""
from scapy.layers.inet import TCP

from layerguard.layers import ARP_SPOOF, BRUTE_FORCE, LAYER_OF, PORT_SCAN, SYN_FLOOD

from . import hosts
from .hosts import CLIENTS, ROUTER, SERVER
from .normal import HTTP_401, SSH_SERVER_BANNER, http_login_post


def truth(attack, attacker, target, start, end, description, **extra):
    entry = {
        "attack": attack,
        "layer": LAYER_OF[attack],
        "attacker_ip": attacker.ip,
        "attacker_mac": attacker.mac,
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
        tr.syn_only(scanner, target, sport, port, t)
        if port in open_ports:
            tr.ip_packet(target, scanner, TCP(sport=port, dport=sport, flags="SA"), t + 0.0004)
            tr.ip_packet(scanner, target, TCP(sport=sport, dport=port, flags="R"), t + 0.0008)
        else:
            tr.ip_packet(target, scanner, TCP(sport=port, dport=sport, flags="RA"), t + 0.0004)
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
        tr.syn_only(flooder, target, sport, dport, t)
        tr.ip_packet(target, flooder, TCP(sport=dport, dport=sport, flags="SA"), t + 0.0003)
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
