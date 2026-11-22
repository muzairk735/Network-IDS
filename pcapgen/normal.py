"""Ordinary, harmless network activity.

The traffic is deliberately varied. It contains several "traps" that a
badly tuned rule might mistake for an attack:

  * a busy moment where the web server gets ~150 COMPLETED connections in
    4 seconds                                   (trap for the SYN flood rule)
  * a browser opening several parallel connections, and servers replying to
    many different client ports                (trap for the port scan rule)
  * an admin checking 5 services on the server  (trap for the port scan rule)
  * a user mistyping their web password 3 times, and two normal SSH logins
                                                (trap for the brute-force rule)
  * new devices sending "ARP probes" with sender IP 0.0.0.0, plus normal
    gratuitous ARP announcements               (trap for the ARP spoof rule)
"""
from scapy.layers.inet import TCP

from . import hosts
from .hosts import CLIENTS, ROUTER, SERVER

HTTP_OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n<html>hello</html>\r\n"


def http_get(path: str, host: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: demo-browser\r\n\r\n".encode()


def http_login_post(user: str, attempt: str) -> bytes:
    # Fake form data. The "password" field is a made-up placeholder, not a real secret.
    body = f"username={user}&password=fake-{attempt}"
    return (f"POST /login HTTP/1.1\r\nHost: server.lan\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{body}").encode()


HTTP_401 = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 13\r\n\r\nLogin failed\n"
HTTP_302 = b"HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nContent-Length: 0\r\n\r\n"
SSH_SERVER_BANNER = b"SSH-2.0-OpenSSH_9.6\r\n"
SSH_CLIENT_BANNER = b"SSH-2.0-OpenSSH_9.6 demo-client\r\n"


def add_normal_traffic(tr, start: float, duration: float):
    """Add `duration` seconds of benign traffic beginning at time `start`."""
    rng = tr.rng
    end = start + duration
    lan_devices = CLIENTS + [SERVER]

    # 1. ARP: everyone learns the router's MAC right at the start, and again
    #    roughly every minute (real systems refresh their ARP cache).
    for i, dev in enumerate(lan_devices):
        t = start + 0.01 * (i + 1)
        while t < end:
            tr.arp_request_reply(dev, ROUTER, t)
            tr.arp_request_reply(ROUTER, dev, t + 0.2)   # router asks back
            t += rng.uniform(50, 70)
    # clients also look up the local server's MAC before talking to it
    for i, client in enumerate(CLIENTS):
        tr.arp_request_reply(client, SERVER, start + 0.1 + 0.01 * i)
    # gratuitous ARP announcement from the server (same, correct MAC)
    tr.gratuitous_arp(SERVER, start + duration * 0.3)
    # new devices join: 3 probes with sender IP 0.0.0.0, then an announcement.
    # Both devices "claim" 0.0.0.0, which must NOT count as spoofing.
    for dev, when in zip(hosts.NEW_DEVICES, (0.4, 0.7)):
        t = start + duration * when
        for k in range(3):
            tr.arp_probe(dev, t + k)
        tr.gratuitous_arp(dev, t + 4)

    # 2. Web browsing by every client: DNS lookup, then 1-6 parallel
    #    connections to that website (HTTPS mostly, some plain HTTP).
    for client in CLIENTS:
        t = start + rng.uniform(0.5, 3)
        while t < end - 2:
            name, site = rng.choice(hosts.WEBSITES)
            t = tr.dns_lookup(client, ROUTER, name, site.ip, t)
            for _ in range(rng.randint(1, 6)):
                begin = t + rng.uniform(0, 0.2)
                if rng.random() < 0.7:
                    # HTTPS: content is encrypted, so we just use random bytes
                    hello = rng.randbytes(rng.randint(200, 500))
                    reply = rng.randbytes(rng.randint(800, 1400))
                    tr.tcp_session(client, site, 443, begin, [(hello, reply)], rtt=0.02)
                else:
                    tr.tcp_session(client, site, 80, begin,
                                   [(http_get("/", name), HTTP_OK)], rtt=0.02)
            t += rng.uniform(3, 12)

    # 3. Time sync and a few pings
    for i, client in enumerate(CLIENTS):
        tr.ntp_query(client, hosts.NTP_SERVER, start + 1 + i * 0.5)
    tr.ping(CLIENTS[0], ROUTER, start + duration * 0.2)

    # 4. BUSY MOMENT: the local web server gets ~150 connections in 4 s.
    #    All of them complete their handshake, so this is NOT a SYN flood.
    busy = start + duration * 0.5
    for _ in range(150):
        client = rng.choice(CLIENTS)
        tr.tcp_session(client, SERVER, 443, busy + rng.uniform(0, 4),
                       [(rng.randbytes(300), rng.randbytes(1200))])

    # 5. An admin checks five services on the server (5 ports: not a scan).
    admin = CLIENTS[1]
    t = start + duration * 0.15
    for port in (22, 80, 443, 8080, 3306):
        t = tr.tcp_session(admin, SERVER, port, t, [(b"ping\r\n", b"ok\r\n")]) + 0.3

    # 6. Two ordinary SSH logins from the same user.
    sshuser = CLIENTS[2]
    for when in (0.2, 0.6):
        tr.tcp_session(sshuser, SERVER, 22, start + duration * when,
                       [(SSH_CLIENT_BANNER, SSH_SERVER_BANNER),
                        (rng.randbytes(600), rng.randbytes(900)),
                        (rng.randbytes(200), rng.randbytes(200))])

    # 7. Web login: a user mistypes the password 3 times, then succeeds.
    #    Another user logs in on the first try.
    t = start + duration * 0.25
    typo_user = CLIENTS[3]
    t = tr.tcp_session(typo_user, SERVER, 80, t, [(http_get("/login", "server.lan"), HTTP_OK)])
    for k in range(3):
        t = tr.tcp_session(typo_user, SERVER, 80, t + rng.uniform(3, 6),
                           [(http_login_post("dana", f"typo{k}"), HTTP_401)])
    tr.tcp_session(typo_user, SERVER, 80, t + 5, [(http_login_post("dana", "right"), HTTP_302)])
    tr.tcp_session(CLIENTS[0], SERVER, 80, start + duration * 0.55,
                   [(http_login_post("ali", "right"), HTTP_302)])

    # 8. Small failures that happen on every real network:
    #    a connection to a closed port is refused with RST ...
    t = start + duration * 0.35
    sport = tr.ephemeral_port()
    tr.syn_only(CLIENTS[4], SERVER, sport, 8443, t)
    tr.ip_packet(SERVER, CLIENTS[4], TCP(sport=8443, dport=sport, flags="RA"), t + 0.001)
    #    ... and an offline server never answers (the client retries the same SYN)
    sport = tr.ephemeral_port()
    for retry_delay in (0, 1, 3):
        tr.syn_only(CLIENTS[4], hosts.DEAD_SERVER, sport, 443, t + 2 + retry_delay)
