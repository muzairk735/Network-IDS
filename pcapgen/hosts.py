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
# Every attacker is just a different (fake) address written into the packets.
# Nothing is ever sent anywhere: the packets only go into PCAP files.
# L2 Data Link
ARP_ATTACKER = Host("arp-attacker", "192.168.1.66", "de:ad:be:ef:00:66")
MAC_FLOODER = Host("mac-flooder", "192.168.1.67", "de:ad:be:ef:00:67")
ARP_SCANNER = Host("arp-scanner", "192.168.1.68", "de:ad:be:ef:00:68")
# L3 Network
PING_SWEEPER = Host("ping-sweeper", "192.168.1.71", "de:ad:be:ef:00:71")
ICMP_FLOODER = Host("icmp-flooder", "192.168.1.72", "de:ad:be:ef:00:72")
SMURF_ATTACKER = Host("smurf-attacker", "192.168.1.73", "de:ad:be:ef:00:73")
# L4 Transport
SCANNER = Host("scanner", "192.168.1.70", "de:ad:be:ef:00:70")
FLOODER = Host("flooder", "192.168.1.80", "de:ad:be:ef:00:80")
STEALTH_SCANNER = Host("stealth-scanner", "192.168.1.75", "de:ad:be:ef:00:75")
# The distributed SYN flood uses many forged ("spoofed") senders from this
# private range; they look like far-away internet hosts behind the router.
SPOOFED_PREFIX = "10.20."
# L7 Application
SSH_BRUTER = Host("ssh-bruteforcer", "192.168.1.90", "de:ad:be:ef:00:90")
WEB_BRUTER = Host("web-bruteforcer", "192.168.1.91", "de:ad:be:ef:00:91")
DNS_TUNNELER = Host("dns-tunneler", "192.168.1.92", "de:ad:be:ef:00:92")
WEB_ATTACKER = Host("web-attacker", "192.168.1.93", "de:ad:be:ef:00:93")

LAN_BROADCAST = "192.168.1.255"   # "everyone on 192.168.1.0/24"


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
