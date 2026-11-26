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

Phase 2.5 added look-alikes for the eight new rules (section 9):
  * a few ordinary pings, an admin pinging 3 machines   (ping sweep, ICMP flood)
  * a rebooted laptop asking ARP for 6 neighbours        (ARP scan)
  * long but legitimate cloud/CDN DNS names, plus 3 very long "reputation
    check" lookups that ARE suspicious by length         (DNS tunneling)
  * web requests containing harmless words like "select", "union", "drop",
    "script", "--" and apostrophes                       (web attack)
  * every TCP connection ends normally with FIN+ACK      (stealth/FIN scan)
"""
from urllib.parse import quote_plus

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


def http_post(path: str, body: str) -> bytes:
    return (f"POST {path} HTTP/1.1\r\nHost: server.lan\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{body}").encode()


# Long names that real cloud services and CDNs use. Long, but every label stays
# short and mostly non-random, so none of them is suspicious on its own.
CDN_NAMES = [
    "e3b0c44298fc1c14.cdn.cloudprovider.example.test",
    "my-load-balancer-1234567890.us-west-2.elb.cloudprovider.example.test",
    "selector1-contoso-com._domainkey.contoso.onmicrosoft.example.test",
    "r4---sn-q4fl6n7s.videocdn.example.test",
    "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.lambda-url.us-east-1.on.example.test",
    "ec2-203-0-113-25.eu-west-1.compute.cloudprovider.example.test",
]
# Some antivirus products look up file fingerprints over DNS. These names ARE
# suspicious by length (a 48-character label), but a PC sends only a handful.
AV_LOOKUP = "{}.0.4e.3.avqs.antivirus-vendor.example.test"

# Harmless web requests that contain words from the attack patterns.
HARMLESS_WEB = [
    ("GET", "/products?category=select-models&sort=price", ""),
    ("GET", "/search?q=" + quote_plus("union station opening hours"), ""),
    ("GET", "/docs/javascript-tutorial.html", ""),
    ("GET", "/blog/2026--year-in-review", ""),
    ("GET", "/search?q=" + quote_plus("don't or won't"), ""),
    ("GET", "/recipes?q=" + quote_plus("O'Brien's 1=1 bread -- easy"), ""),
    ("POST", "/contact", "message=" + quote_plus(
        "Please select a time to drop off my parcel -- I'm free 1-3pm. "
        "My script for the play is attached; or call me.")),
]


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
    seq = tr.syn_only(CLIENTS[4], SERVER, sport, 8443, t)
    tr.answer_syn(SERVER, CLIENTS[4], sport, 8443, seq, t + 0.001, port_open=False)
    #    ... and an offline server never answers (the client retries the same SYN)
    sport = tr.ephemeral_port()
    for retry_delay in (0, 1, 3):
        tr.syn_only(CLIENTS[4], hosts.DEAD_SERVER, sport, 443, t + 2 + retry_delay)

    # 9. Look-alikes for the Phase 2.5 rules ------------------------------------
    # 9a. ordinary pings: a user checks a website (4 pings, 1 per second) and an
    #     admin checks three machines (2 pings each). Far from a sweep or flood.
    tr.ping(CLIENTS[2], hosts.WEBSITES[0][1], start + duration * 0.4)
    t = start + duration * 0.45
    for host in (SERVER, ROUTER, hosts.NEW_DEVICES[0]):
        tr.ping(CLIENTS[1], host, t, count=2)
        t += 2.5

    # 9b. a laptop that just rebooted asks ARP for the 6 devices it talks to
    rebooted = CLIENTS[4]
    t = start + duration * 0.65
    for k, other in enumerate([ROUTER, SERVER] + CLIENTS[:3] + [hosts.NEW_DEVICES[1]]):
        tr.arp_request_reply(rebooted, other, t + 0.05 * k)

    # 9c. long but legitimate DNS names, looked up now and then by every client
    for i, client in enumerate(CLIENTS):
        t = start + 5 + 7 * i
        while t < end - 1:
            tr.dns_lookup(client, ROUTER, rng.choice(CDN_NAMES), "10.10.0.50", t)
            t += rng.uniform(30, 60)
    #     ... and 3 antivirus look-ups within a minute (suspicious, but only 3)
    t = start + duration * 0.3
    for _ in range(3):
        fingerprint = rng.randbytes(24).hex()             # 48 characters
        tr.dns_lookup(CLIENTS[0], ROUTER, AV_LOOKUP.format(fingerprint), "127.0.0.2", t)
        t += 15

    # 9d. web requests to the local server containing harmless "attack words"
    t = start + duration * 0.42
    for k, (method, path, body) in enumerate(HARMLESS_WEB):
        client = CLIENTS[k % len(CLIENTS)]
        request = (http_get(path, "server.lan") if method == "GET"
                   else http_post(path, body))
        t = tr.tcp_session(client, SERVER, 80, t, [(request, HTTP_OK)]) + rng.uniform(1, 3)
