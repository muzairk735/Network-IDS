"""Stealth scan detector (Layer 4, Transport).

Background: every TCP packet carries "flags", little on/off switches:
SYN (start), ACK (acknowledge), FIN (finish), RST (reset), PSH (push),
URG (urgent). Normal TCP only uses a few combinations: SYN, SYN+ACK, ACK,
PSH+ACK, FIN+ACK, RST. Scanners send packets with combinations that no
normal program ever sends, because closed ports answer them with RST while
open ports stay silent. Old firewalls and logs that only watch for SYNs
miss them, hence "stealth" scan:

  NULL scan : no flags at all
  FIN scan  : only FIN. A real "goodbye" (FIN) always comes inside an
              existing connection, and EVERY packet of an existing connection
              carries ACK. So a FIN without ACK can't belong to any connection.
  Xmas scan : FIN + PSH + URG ("lit up like a Christmas tree")

Rule: one source sends more than `max_odd_packets` such packets to one target
within `window_seconds`. The alert says which scan types were seen.

(Note: these probes have no ACK, so the port scan detector also counts them.
A stealth scan of many ports therefore ALSO raises a port scan alert. That is
correct: it is a port scan, done in a sneaky way.)
"""
from ..layers import STEALTH_SCAN
from ..tracker import SlidingWindow
from .base import Detector, how_long

SCAN_TYPES = {
    frozenset(): "NULL",
    frozenset("F"): "FIN",
    frozenset("FPU"): "Xmas",
}


def scan_type(tcp_flags: str) -> str | None:
    """'' -> 'NULL', 'F' -> 'FIN', 'FPU' -> 'Xmas', anything normal -> None."""
    return SCAN_TYPES.get(frozenset(tcp_flags))


class StealthScanDetector(Detector):
    attack = STEALTH_SCAN

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_packets = settings["max_odd_packets"]
        self.high_packets = settings["high_severity_packets"]
        # key: (source, target), value: (scan type, port)
        self.probes = SlidingWindow(self.window_seconds)

    def process(self, packet):
        if not packet.is_tcp:
            return []
        kind = scan_type(packet.tcp_flags)
        if kind is None:
            return []
        key = (packet.src_ip, packet.dst_ip)
        self.probes.add(key, packet.timestamp, (kind, packet.dst_port))
        events = self.probes.events(key, packet.timestamp)
        if len(events) <= self.max_packets:
            return []
        kinds = list(dict.fromkeys(k for _, (k, _) in events))   # in first-seen order
        ports = {port for _, (_, port) in events}
        seconds = packet.timestamp - events[0][0]
        return [self.make_alert(
            packet, severity="high" if len(events) >= self.high_packets else "medium",
            source_ip=packet.src_ip, source_mac=packet.src_mac, target=packet.dst_ip,
            count=len(events),
            rule=f"stealth_scan.odd_flags: more than {self.max_packets} NULL/FIN/Xmas "
                 f"packets within {self.window_seconds}s",
            explanation=f"{packet.src_ip} sent {len(events)} oddly-marked packets "
                        f"({', '.join(kinds)} scan) to {len(ports)} ports of "
                        f"{packet.dst_ip} in {how_long(seconds)}. Normal programs never "
                        f"send these: it is a scan trying to stay hidden.")]

    def cleanup(self, now):
        self.probes.cleanup(now)
