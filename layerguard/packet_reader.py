"""Reading packets and turning them into simple `PacketInfo` records.

Two ways to get packets:
  * read_pcap(path)        - from a recording file (used for testing)
  * capture_live(iface, f) - from a real network interface (needs sudo)

Scapy packets are rich, complicated objects. `extract_info()` copies just the
fields our detectors need into a small, flat `PacketInfo` record, so the
detectors never have to know anything about Scapy.
"""
from dataclasses import dataclass

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapReader

ARP_REQUEST, ARP_REPLY = 1, 2
ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST = 0, 8   # "pong" and "ping"
MAX_HTTP_TEXT = 4096   # how much of an HTTP request we keep for content matching


@dataclass
class PacketInfo:
    timestamp: float              # seconds since 1 Jan 1970 (Unix time)
    src_mac: str | None = None    # Layer 2 (Ethernet) addresses
    dst_mac: str | None = None
    src_ip: str | None = None     # Layer 3 (IP) addresses
    dst_ip: str | None = None
    protocol: str = "OTHER"       # "ARP", "TCP", "UDP", "ICMP" or "OTHER"
    src_port: int | None = None   # Layer 4 ports (TCP/UDP only)
    dst_port: int | None = None
    tcp_flags: str = ""           # e.g. "S" (SYN), "SA" (SYN+ACK), "PA", "FA", "R"
    # ARP fields (only for ARP packets)
    arp_op: int | None = None     # 1 = request ("who has?"), 2 = reply ("is at")
    arp_src_ip: str | None = None   # the IP the sender claims to own
    arp_src_mac: str | None = None  # the MAC the sender says owns that IP
    arp_dst_ip: str | None = None
    # Layer 7: first line of an HTTP message, if this TCP packet carries one
    http_method: str | None = None  # e.g. "POST"
    http_path: str | None = None    # e.g. "/login"
    http_status: int | None = None  # e.g. 401 (only in responses)
    http_request: str | None = None  # the whole request text (first 4 KB), only for requests
    # Layer 3: ICMP message type (8 = echo request "ping", 0 = echo reply)
    icmp_type: int | None = None
    # Layer 7: the name asked for in a DNS query, e.g. "www.example.test" (queries only)
    dns_query: str | None = None

    # Convenience checks on the TCP flags (letters: S=SYN A=ACK F=FIN R=RST P=PSH U=URG)
    @property
    def is_tcp(self) -> bool:
        return self.protocol == "TCP"

    @property
    def syn(self) -> bool:
        return "S" in self.tcp_flags

    @property
    def ack(self) -> bool:
        return "A" in self.tcp_flags

    @property
    def rst(self) -> bool:
        return "R" in self.tcp_flags

    @property
    def is_connection_start(self) -> bool:
        """A pure SYN: the very first packet of a TCP handshake."""
        return self.is_tcp and self.syn and not self.ack


def parse_http_first_line(payload: bytes):
    """Return (method, path, status) from the first line of an HTTP message.

    "POST /login HTTP/1.1"       -> ("POST", "/login", None)
    "HTTP/1.1 401 Unauthorized"  -> (None, None, 401)
    anything else                -> (None, None, None)
    """
    first_line = payload.split(b"\r\n", 1)[0][:200]
    try:
        words = first_line.decode("ascii").split(" ")
    except UnicodeDecodeError:
        return None, None, None          # binary data (e.g. encrypted HTTPS/SSH)
    if len(words) >= 2 and words[0].startswith("HTTP/1.") and words[1].isdigit():
        return None, None, int(words[1])
    if (len(words) == 3 and words[2].startswith("HTTP/1.")
            and words[0] in ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS")):
        return words[0], words[1], None
    return None, None, None


def extract_info(packet) -> PacketInfo:
    """Copy the useful fields of one Scapy packet into a PacketInfo."""
    info = PacketInfo(timestamp=float(packet.time))

    if Ether in packet:
        info.src_mac = packet[Ether].src
        info.dst_mac = packet[Ether].dst

    if ARP in packet:
        arp = packet[ARP]
        info.protocol = "ARP"
        info.arp_op = int(arp.op)
        info.arp_src_ip = arp.psrc
        info.arp_src_mac = arp.hwsrc
        info.arp_dst_ip = arp.pdst
        return info

    if IP not in packet:
        return info          # e.g. IPv6 or other protocols: not analysed (see docs)
    info.src_ip = packet[IP].src
    info.dst_ip = packet[IP].dst

    if TCP in packet:
        tcp = packet[TCP]
        info.protocol = "TCP"
        info.src_port, info.dst_port = int(tcp.sport), int(tcp.dport)
        info.tcp_flags = str(tcp.flags)
        if Raw in packet:
            payload = bytes(packet[Raw].load)
            info.http_method, info.http_path, info.http_status = parse_http_first_line(payload)
            if info.http_method:
                # latin-1 turns every byte into some character, so this never fails
                info.http_request = payload[:MAX_HTTP_TEXT].decode("latin-1")
    elif UDP in packet:
        info.protocol = "UDP"
        info.src_port, info.dst_port = int(packet[UDP].sport), int(packet[UDP].dport)
        info.dns_query = dns_query_name(packet)
    elif ICMP in packet:
        info.protocol = "ICMP"
        info.icmp_type = int(packet[ICMP].type)
    return info


def dns_query_name(packet) -> str | None:
    """The name a DNS *query* asks for ("www.example.test"), or None.

    Scapy recognises DNS on UDP port 53. Answers (qr=1) are ignored: we only
    care about what a computer asks.
    """
    if DNS not in packet:
        return None
    dns = packet[DNS]
    try:
        if dns.qr != 0 or not dns.qd:
            return None
        name = dns.qd[0].qname
    except (AttributeError, IndexError, TypeError):
        return None                       # a broken / unusual DNS packet
    if isinstance(name, bytes):
        name = name.decode("latin-1")
    return name.rstrip(".").lower() or None


def read_pcap(path):
    """Yield one PacketInfo per packet in a PCAP file, oldest first.

    PcapReader reads the file bit by bit, so even huge files use little memory.
    """
    with PcapReader(str(path)) as reader:
        for packet in reader:
            yield extract_info(packet)


def open_capture_socket(interface: str):
    """Open a socket that receives every packet on `interface` (needs sudo).

    Loopback ("lo") detail: Linux hands each loopback packet to capture
    programs TWICE, once as "outgoing" and once as "incoming". tcpdump hides
    the outgoing copy; we do the same, otherwise every packet would be counted
    twice. Scapy's L2Socket skips outgoing copies; L2ListenSocket keeps them.
    On other interfaces we keep outgoing packets: they are the only copy of
    what this computer itself sends.
    """
    from scapy.config import conf
    if interface == "lo":
        return conf.L2socket(iface=interface)    # skips the duplicate outgoing copies
    return conf.L2listen(iface=interface)


def capture_live(interface: str | None, on_packet, on_idle=None, offline=None):
    """Capture packets from a network interface and call on_packet(PacketInfo)
    for each one, until the user presses Ctrl+C.

    Needs administrator rights (run with sudo). The socket is opened first, so
    a missing permission shows up immediately as a PermissionError.

    We listen in 1-second slices and call `on_idle()` after each slice. The
    engine uses that to save pending updates to the database even when no
    packets arrive (otherwise the final numbers of an alert would only be
    saved when the next packet came along). Packets that arrive between two
    slices wait in the socket's buffer, so none are lost.

    `offline` (a PCAP path) makes Scapy replay a file through the same
    packet callback instead; the tests use this because they can't run sudo.
    """
    from scapy.sendrecv import sniff   # imported here: only needed in live mode

    def handle(packet):
        on_packet(extract_info(packet))

    if offline:
        sniff(offline=offline, store=False, prn=handle)
        return
    sock = open_capture_socket(interface)
    try:
        while True:
            sniff(opened_socket=sock, store=False, prn=handle, timeout=1)
            if on_idle:
                on_idle()
    finally:
        sock.close()
