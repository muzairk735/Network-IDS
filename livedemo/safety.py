"""Safety checks for the live attack demo. EVERY packet goes through here.

The live demo may only ever "attack" this computer itself, through the
loopback range 127.0.0.0/8 (127.0.0.1 = "me"). Packets to these addresses never
leave the computer: Linux delivers them internally, through the `lo` interface.

Two loopback addresses are forbidden as well: 127.0.0.53 and 127.0.0.54 are the
system's own DNS resolvers (systemd-resolved) on this WSL machine. They FORWARD
questions to real DNS servers on the internet, so a fake DNS tunnel sent to them
would leave the computer. Our DNS demo therefore uses its own tiny "DNS sink" on
127.0.0.1 that just swallows the queries.
"""
import ipaddress
import socket

LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
FORWARDING_RESOLVERS = {"127.0.0.53", "127.0.0.54"}


class UnsafeAddress(Exception):
    """An address outside the loopback range (or a resolver that forwards to the internet)."""


def check_address(ip: str) -> str:
    """Return `ip` unchanged if it is safe for the demo, otherwise refuse loudly."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        raise UnsafeAddress(f"refusing: {ip!r} is not an IP address") from None
    if address not in LOOPBACK:
        raise UnsafeAddress(f"refusing: {ip} is outside 127.0.0.0/8. The live demo only "
                            f"ever attacks this computer itself.")
    if ip in FORWARDING_RESOLVERS:
        raise UnsafeAddress(f"refusing: {ip} is the system DNS resolver, which forwards "
                            f"queries to the internet.")
    return ip


class RawSender:
    """Sends hand-made IP packets (built with Scapy) through a raw socket.

    A "raw socket" lets a program write the whole IP packet itself, including
    a forged source address and unusual TCP flags. That is why it needs root
    (sudo). Before each packet is sent, BOTH its source and its destination
    address are checked by check_address().

    dry_run=True: check and count the packets, but don't send anything
    (used by the tests and by `--dry-run`, which need no sudo).
    """

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.sent = 0
        self.sock = None
        if not dry_run:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            # IP_HDRINCL: "the IP header is included": we wrote it ourselves
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    def send(self, packet):
        """`packet` is a Scapy IP packet, e.g. IP(src=..., dst=...)/TCP(...)."""
        check_address(packet.src)
        check_address(packet.dst)
        if not self.dry_run:
            self.sock.sendto(bytes(packet), (packet.dst, 0))
        self.sent += 1

    def close(self):
        if self.sock:
            self.sock.close()
