"""SYN flood detector (Layer 4, Transport).

Background: a TCP connection starts with a "three-way handshake":
    client -> SYN          ("can we talk?")
    server -> SYN/ACK      ("yes, I've reserved memory for you")
    client -> ACK          ("great, let's go")
Between steps 2 and 3 the connection is "half-open": the server is holding
memory and waiting. In a SYN flood the attacker sends thousands of SYNs and
never sends the final ACK, so the server's waiting room fills up and real
users can't connect.

Rule: more than `max_half_open` half-open connections to one target
(IP and port) within `window_seconds`. A handshake stops being half-open
when the client's ACK arrives or when either side sends RST (hang up).
Busy-but-healthy servers get many SYNs too, but their handshakes complete
within milliseconds, so they never pile up.

Single source or distributed? The count is per TARGET, adding up the SYNs of
all senders. Then we look at who sent them:
  * one source sent at least half      -> single-source flood, attacker named
  * at least `distributed_min_sources` different sources and none sent half
                                       -> DISTRIBUTED flood (many machines, or
                                          many forged addresses). Each sender
                                          alone may look harmless; only the
                                          total gives them away. No attacker
                                          can be named.
"""
from ..layers import SYN_FLOOD
from ..tracker import HalfOpenTracker
from .base import Detector


class SynFloodDetector(Detector):
    attack = SYN_FLOOD

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_half_open = settings["max_half_open"]
        self.high_half_open = settings["high_severity_half_open"]
        self.min_sources = settings["distributed_min_sources"]
        self.half_open = HalfOpenTracker(self.window_seconds)

    def process(self, packet):
        if not packet.is_tcp:
            return []
        to_target = ((packet.dst_ip, packet.dst_port), (packet.src_ip, packet.src_port))
        if packet.is_connection_start:
            self.half_open.syn_seen(*to_target, packet.timestamp)
            return self._check(packet, to_target[0])
        if packet.rst:
            # RST can be sent by either side, so clear both directions
            self.half_open.handshake_done(*to_target)
            self.half_open.handshake_done((packet.src_ip, packet.src_port),
                                          (packet.dst_ip, packet.dst_port))
        elif packet.ack and not packet.syn:
            self.half_open.handshake_done(*to_target)   # client's final ACK
        return []

    def _check(self, packet, target):
        count = self.half_open.count(target, packet.timestamp)
        if count <= self.max_half_open:
            return []
        # Who is sending them? Floods often fake ("spoof") their source IP,
        # so only name an attacker if one IP sent most of the SYNs.
        sources = self.half_open.sources(target)
        top_ip, top_count = sources.most_common(1)[0]
        attacker = top_ip if top_count * 2 >= count else None
        target_text = f"{target[0]}:{target[1]}"
        if attacker is None and len(sources) >= self.min_sources:
            rule = (f"syn_flood.distributed: more than {self.max_half_open} half-open "
                    f"connections from at least {self.min_sources} sources within "
                    f"{self.window_seconds}s")
            origin = (f"a distributed attack: {len(sources)} different senders, "
                      f"each sending only a few")
        else:
            rule = (f"syn_flood.half_open: more than {self.max_half_open} half-open "
                    f"connections within {self.window_seconds}s")
            origin = (f"mostly from {top_ip}" if attacker
                      else f"from {len(sources)} different senders, probably with fake "
                           f"addresses")
        return [self.make_alert(
            packet, severity="high" if count >= self.high_half_open else "medium",
            source_ip=attacker, target=target_text, count=count,
            source_mac=packet.src_mac if packet.src_ip == attacker else None,
            rule=rule,
            explanation=f"{target_text} received {count} connection requests in "
                        f"{self.window_seconds} seconds that were never completed "
                        f"({origin}). This fills up the server so real users can't "
                        f"connect.")]

    def cleanup(self, now):
        self.half_open.cleanup(now)
