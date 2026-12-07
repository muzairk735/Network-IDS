"""ARP spoofing detector (Layer 2, Data Link).

Background: on a local network, devices find each other's MAC (hardware)
address using ARP. Device A asks "who has 192.168.1.1?" and the owner
answers "192.168.1.1 is at 02:00:00:00:00:01". Nobody checks the answers,
so an attacker can simply lie: "192.168.1.1 is at MY MAC". Victims then send
their traffic to the attacker (a "man-in-the-middle").

Rule: one IP address claimed by more than `max_macs_per_ip` different MAC
addresses within `window_seconds`. A real IP normally belongs to one MAC.
Optionally, `trusted_bindings` lists IP->MAC pairs that are known to be
correct; anyone else claiming those IPs is flagged straight away.
"""
from ..layers import ARP_SPOOF
from ..tracker import SlidingWindow
from .base import Detector


class ArpSpoofDetector(Detector):
    attack = ARP_SPOOF

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_macs = settings["max_macs_per_ip"]
        self.severity = settings["severity"]
        self.trusted = {ip: mac.lower() for ip, mac in (settings.get("trusted_bindings") or {}).items()}
        self.claims = SlidingWindow(self.window_seconds)   # key: IP, value: MAC claiming it
        # The first MAC ever seen claiming each IP: assumed to be its genuine owner.
        # Kept separately (not just "the oldest claim still in the window"),
        # otherwise, once the owner's old claims age out of the window, the
        # attacker's claim would look like the oldest one and the real owner
        # would be accused instead. Forgotten only when the IP goes quiet.
        self.first_owner = {}

    def process(self, packet):
        if packet.protocol != "ARP" or not packet.arp_src_ip:
            return []
        ip, mac = packet.arp_src_ip, packet.arp_src_mac.lower()
        # 0.0.0.0 is used by new devices asking "is this IP free?" (ARP probe).
        # They are not claiming any address, so many MACs using it is normal.
        if ip == "0.0.0.0":
            return []
        self.claims.add(ip, packet.timestamp, mac)
        self.first_owner.setdefault(ip, mac)

        trusted_mac = self.trusted.get(ip)
        if trusted_mac and mac != trusted_mac:
            return [self.make_alert(
                packet, severity=self.severity, target=ip, source_mac=mac, count=2,
                rule=f"arp_spoof.trusted_binding: {ip} must be {trusted_mac}",
                explanation=f"Device {mac} is pretending to be {ip}, but {ip} officially "
                            f"belongs to device {trusted_mac}. Traffic meant for {ip} "
                            f"could be secretly redirected to the impostor.")]

        macs = self.claims.distinct_values(ip, packet.timestamp)
        if len(macs) <= self.max_macs:
            return []
        # The MAC we saw first (or the trusted one) is assumed genuine; any
        # other MAC claiming this IP is a suspect. We only alert on packets
        # sent BY a suspect: when the genuine owner speaks again after the
        # attack, that honest packet must not raise a new alert.
        original = trusted_mac or self.first_owner[ip]
        if mac == original:
            return []
        suspect = mac
        return [self.make_alert(
            packet, severity=self.severity, target=ip, source_mac=suspect, count=len(macs),
            rule=f"arp_spoof.ip_mac_conflict: more than {self.max_macs} MAC per IP "
                 f"within {self.window_seconds}s",
            explanation=f"Device {suspect} is pretending to be {ip}, an address that already "
                        f"belongs to device {original}. Traffic meant for {ip} could be "
                        f"secretly redirected to the impostor.")]

    def cleanup(self, now):
        self.claims.cleanup(now)
        for ip in [ip for ip in self.first_owner if self.claims.count(ip, now) == 0]:
            del self.first_owner[ip]
