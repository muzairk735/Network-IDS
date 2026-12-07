"""Ping sweep detector (Layer 3, Network).

Background: "ping" sends an ICMP echo request ("are you there?") and the
other computer answers with an echo reply. Pinging every address of a
network one after the other (a "ping sweep", e.g. `nmap -sn` or `fping -g`)
shows an attacker which computers are switched on: the first step before
attacking them.

A normal user pings one or two machines when something doesn't work.

Rule: one source sends echo requests to more than `max_distinct_hosts`
different hosts within `window_seconds`.
"""
from ..layers import PING_SWEEP
from ..packet_reader import ICMP_ECHO_REQUEST
from ..tracker import SlidingWindow
from .base import Detector, network_24, how_long


class PingSweepDetector(Detector):
    attack = PING_SWEEP

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_hosts = settings["max_distinct_hosts"]
        self.high_hosts = settings["high_severity_hosts"]
        self.pinged = SlidingWindow(self.window_seconds)   # key: source IP, value: host pinged

    def process(self, packet):
        if packet.icmp_type != ICMP_ECHO_REQUEST:
            return []
        src = packet.src_ip
        self.pinged.add(src, packet.timestamp, packet.dst_ip)
        hosts = self.pinged.distinct_values(src, packet.timestamp)
        if len(hosts) <= self.max_hosts:
            return []
        seconds = packet.timestamp - self.pinged.first_time(src, packet.timestamp)
        target = network_24(hosts[0])
        return [self.make_alert(
            packet, severity="high" if len(hosts) >= self.high_hosts else "medium",
            source_ip=src, source_mac=packet.src_mac, target=target, count=len(hosts),
            rule=f"ping_sweep.distinct_hosts: more than {self.max_hosts} hosts pinged "
                 f"within {self.window_seconds}s",
            explanation=f"{src} pinged {len(hosts)} different computers in "
                        f"{how_long(seconds)} to find out which ones on {target} are "
                        f"switched on.")]

    def cleanup(self, now):
        self.pinged.cleanup(now)
