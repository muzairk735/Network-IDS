"""Smurf attack detector (Layer 3, Network).

Background: a "broadcast address" means "everyone on this network" (for the
network 192.168.1.0/24 it is 192.168.1.255). In a Smurf attack the attacker
sends pings to the broadcast address, but writes the VICTIM's IP as the
sender. Every host on the network then answers the victim at once, so one
small ping turns into dozens of replies (an "amplification" attack).

Normal computers almost never ping a broadcast address. (Modern systems
ignore such pings, which is why Smurf attacks are rare today, but an IDS
should still notice the attempt.)

Rule: more than `max_broadcast_pings` echo requests to a broadcast address,
all carrying the same sender IP, within `window_seconds`.

Who is the attacker? The sender IP is the victim's (forged). But on the local
network the Ethernet frame still carries the attacker's REAL MAC address, so
the alert names the attacker by MAC and the victim as the target.
"""
import ipaddress

from ..layers import SMURF
from ..packet_reader import ICMP_ECHO_REQUEST
from ..tracker import SlidingWindow
from .base import Detector


class SmurfDetector(Detector):
    attack = SMURF

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_pings = settings["max_broadcast_pings"]
        self.severity = settings["severity"]
        # 255.255.255.255 plus the last address of each configured network
        self.broadcast_ips = {"255.255.255.255"} | {
            str(ipaddress.ip_network(net, strict=False).broadcast_address)
            for net in settings["local_networks"]}
        self.pings = SlidingWindow(self.window_seconds)   # key: claimed sender (victim) IP

    def is_broadcast(self, packet) -> bool:
        # Only the destination IP matters: hosts reply only if the IP address is a
        # broadcast address. (A frame to the broadcast MAC with an ordinary IP is
        # ignored by everyone except that IP's owner, so it can't amplify anything.)
        return packet.dst_ip in self.broadcast_ips

    def process(self, packet):
        if packet.icmp_type != ICMP_ECHO_REQUEST or not self.is_broadcast(packet):
            return []
        victim = packet.src_ip
        self.pings.add(victim, packet.timestamp, packet.dst_ip)
        count = self.pings.count(victim, packet.timestamp)
        if count <= self.max_pings:
            return []
        return [self.make_alert(
            packet, severity=self.severity, source_mac=packet.src_mac, target=victim,
            count=count,
            rule=f"smurf.broadcast_pings: more than {self.max_pings} pings to a broadcast "
                 f"address within {self.window_seconds}s",
            explanation=f"{count} pings were sent to the broadcast address {packet.dst_ip} "
                        f"in the last {self.window_seconds} s with the forged sender "
                        f"{victim}, so every host will reply to {victim}. Real sender MAC: "
                        f"{packet.src_mac}.")]

    def cleanup(self, now):
        self.pings.cleanup(now)
