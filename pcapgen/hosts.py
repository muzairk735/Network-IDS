"""The fake network used by every synthetic PCAP.

All IP addresses are private (192.168.1.x for the local network "LAN",
10.10.0.x for pretend "internet" servers behind the router).
All MAC addresses are clearly fake:
  02:00:00:00:00:xx  -> normal devices ("02" marks a locally invented MAC)
  de:ad:be:ef:00:xx  -> attackers (easy to spot by eye)
"""
from dataclasses import dataclass

LAN_PREFIX = "192.168.1."


@dataclass(frozen=True)
class Host:
    name: str
    ip: str
    mac: str = ""  # remote hosts have no MAC on our LAN (we reach them via the router)


# --- normal devices on the LAN ---------------------------------------------
ROUTER = Host("router", "192.168.1.1", "02:00:00:00:00:01")      # also our DNS server
SERVER = Host("server", "192.168.1.10", "02:00:00:00:00:10")     # web (80/443) + SSH (22)
CLIENTS = [
    Host("laptop-a", "192.168.1.20", "02:00:00:00:00:20"),
    Host("laptop-b", "192.168.1.21", "02:00:00:00:00:21"),
    Host("phone-c", "192.168.1.22", "02:00:00:00:00:22"),
    Host("desktop-d", "192.168.1.23", "02:00:00:00:00:23"),
    Host("tablet-e", "192.168.1.24", "02:00:00:00:00:24"),
]
# devices that join the network halfway through (they send "ARP probes")
NEW_DEVICES = [
    Host("new-printer", "192.168.1.30", "02:00:00:00:00:30"),
    Host("new-tv", "192.168.1.31", "02:00:00:00:00:31"),
]

# --- pretend internet servers (private 10.x addresses, reached via router) --
WEBSITES = [
    ("shop.example.test", Host("shop", "10.10.0.5")),
    ("news.example.test", Host("news", "10.10.0.6")),
    ("video.example.test", Host("video", "10.10.0.7")),
    ("mail.example.test", Host("mail", "10.10.0.8")),
]
NTP_SERVER = Host("ntp", "10.10.0.123")
DEAD_SERVER = Host("offline", "10.10.0.99")  # never answers

# --- attackers --------------------------------------------------------------
ARP_ATTACKER = Host("arp-attacker", "192.168.1.66", "de:ad:be:ef:00:66")
SCANNER = Host("scanner", "192.168.1.70", "de:ad:be:ef:00:70")
FLOODER = Host("flooder", "192.168.1.80", "de:ad:be:ef:00:80")
SSH_BRUTER = Host("ssh-bruteforcer", "192.168.1.90", "de:ad:be:ef:00:90")
WEB_BRUTER = Host("web-bruteforcer", "192.168.1.91", "de:ad:be:ef:00:91")


def is_local(host: Host) -> bool:
    return host.ip.startswith(LAN_PREFIX)


def link_macs(src: Host, dst: Host) -> tuple[str, str]:
    """Return (source MAC, destination MAC) as they appear on OUR LAN cable.

    Packets to/from remote servers travel through the router, so the
    router's MAC is used for the remote side.
    """
    src_mac = src.mac if is_local(src) else ROUTER.mac
    dst_mac = dst.mac if is_local(dst) else ROUTER.mac
    return src_mac, dst_mac
