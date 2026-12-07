"""ARP scan detector (Layer 2, Data Link).

Background: ARP requests ask "who has 192.168.1.57? tell me". Every device
answers for its own IP, even when firewalls block everything else, so asking
for EVERY address of the network is a quick, quiet way to list all devices
that are switched on (tools: arp-scan, netdiscover, nmap -sn on a LAN).

A normal device only asks for the few addresses it actually talks to (the
router, a printer, a server).

Rule: one device (identified by its MAC) sends ARP requests for more than
`max_distinct_ips` different IP addresses within `window_seconds`.
"""
from ..layers import ARP_SCAN
from ..packet_reader import ARP_REQUEST
from ..tracker import SlidingWindow
from .base import Detector, network_24, how_long


class ArpScanDetector(Detector):
    attack = ARP_SCAN

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_ips = settings["max_distinct_ips"]
        self.high_ips = settings["high_severity_ips"]
        self.asked = SlidingWindow(self.window_seconds)   # key: asker MAC, value: IP asked for

    def process(self, packet):
        if packet.protocol != "ARP" or packet.arp_op != ARP_REQUEST:
            return []
        # A device announcing its own address ("gratuitous ARP") is not asking anyone.
        if packet.arp_dst_ip == packet.arp_src_ip:
            return []
        mac = packet.arp_src_mac.lower()
        self.asked.add(mac, packet.timestamp, packet.arp_dst_ip)
        ips = self.asked.distinct_values(mac, packet.timestamp)
        if len(ips) <= self.max_ips:
            return []
        seconds = packet.timestamp - self.asked.first_time(mac, packet.timestamp)
        # 0.0.0.0 means "I have no address yet"; then we only know the MAC
        sender_ip = packet.arp_src_ip if packet.arp_src_ip != "0.0.0.0" else None
        who = f"{mac} ({sender_ip})" if sender_ip else mac
        target = network_24(packet.arp_dst_ip)
        return [self.make_alert(
            packet, severity="high" if len(ips) >= self.high_ips else "medium",
            source_ip=sender_ip, source_mac=mac, target=target, count=len(ips),
            rule=f"arp_scan.distinct_ips: more than {self.max_ips} IPs asked for "
                 f"within {self.window_seconds}s",
            explanation=f"{who} asked about {len(ips)} different addresses in "
                        f"{how_long(seconds)} to make a list of every device on the "
                        f"local network {target}.")]

    def cleanup(self, now):
        self.asked.cleanup(now)
