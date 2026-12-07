"""ICMP flood detector (Layer 3, Network).

Background: an ICMP flood ("ping flood") sends echo requests to one victim
as fast as possible. The victim must answer every single one, which uses up
its network connection and processing time, so real traffic suffers.

The normal "ping" command sends one request per second.

Rule: one target receives more than `max_echo_requests` echo requests within
`window_seconds`. As with the SYN flood, we count per TARGET, then name the
attacker only if one source sent at least half of the pings (flooders often
fake their source address).
"""
from collections import Counter

from ..layers import ICMP_FLOOD
from ..packet_reader import ICMP_ECHO_REQUEST
from ..tracker import SlidingWindow
from .base import Detector


class IcmpFloodDetector(Detector):
    attack = ICMP_FLOOD

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_requests = settings["max_echo_requests"]
        self.high_requests = settings["high_severity_echo_requests"]
        self.pings = SlidingWindow(self.window_seconds)   # key: target IP, value: source IP

    def process(self, packet):
        if packet.icmp_type != ICMP_ECHO_REQUEST:
            return []
        target = packet.dst_ip
        self.pings.add(target, packet.timestamp, packet.src_ip)
        sources = Counter(src for _, src in self.pings.events(target, packet.timestamp))
        count = sum(sources.values())
        if count <= self.max_requests:
            return []
        top_ip, top_count = sources.most_common(1)[0]
        attacker = top_ip if top_count * 2 >= count else None
        origin = (f"mostly from {top_ip}" if attacker
                  else f"from {len(sources)} different senders, probably with fake addresses")
        return [self.make_alert(
            packet, severity="high" if count >= self.high_requests else "medium",
            source_ip=attacker, source_mac=packet.src_mac if packet.src_ip == attacker else None,
            target=target, count=count,
            rule=f"icmp_flood.echo_requests: more than {self.max_requests} pings to one "
                 f"target within {self.window_seconds}s",
            explanation=f"{target} was hit by {count} pings in {self.window_seconds} seconds "
                        f"({origin}). A normal ping sends one per second, so this flood "
                        f"is meant to overload it.")]

    def cleanup(self, now):
        self.pings.cleanup(now)
