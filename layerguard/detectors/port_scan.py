"""Port scan detector (Layer 4, Transport).

Background: a "port" is a numbered door on a computer; each service listens
on its own port (SSH 22, web 80/443, ...). Before attacking, an attacker
often knocks on many doors to see which ones are open: a port scan.

What we count: TCP packets WITHOUT the ACK flag. In a normal TCP
conversation, every packet after the very first one carries ACK ("I got your
data"). Packets without ACK are therefore conversation openers (SYN) or the
odd probe packets used by stealth scans (FIN, NULL, Xmas scans). Server
replies always carry ACK, so they are ignored, even though they go to many
different client ports.

Rule: one source sends such packets to more than `max_distinct_ports`
different ports of ONE target within `window_seconds`.
"""
from ..layers import PORT_SCAN
from ..tracker import SlidingWindow
from .base import Detector, how_long


class PortScanDetector(Detector):
    attack = PORT_SCAN

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_ports = settings["max_distinct_ports"]
        self.high_ports = settings["high_severity_ports"]
        self.ports_tried = SlidingWindow(self.window_seconds)  # key: (src, dst), value: port

    def process(self, packet):
        if not packet.is_tcp or packet.ack or packet.rst:
            return []
        key = (packet.src_ip, packet.dst_ip)
        self.ports_tried.add(key, packet.timestamp, packet.dst_port)
        ports = self.ports_tried.distinct_values(key, packet.timestamp)
        if len(ports) <= self.max_ports:
            return []
        seconds = packet.timestamp - self.ports_tried.first_time(key, packet.timestamp)
        severity = "high" if len(ports) >= self.high_ports else "medium"
        return [self.make_alert(
            packet, severity=severity, source_ip=packet.src_ip, source_mac=packet.src_mac,
            target=packet.dst_ip, count=len(ports),
            rule=f"port_scan.distinct_ports: more than {self.max_ports} ports "
                 f"within {self.window_seconds}s",
            explanation=f"{packet.src_ip} knocked on {len(ports)} different ports of "
                        f"{packet.dst_ip} in {how_long(seconds)}, looking for open "
                        f"services to attack.")]

    def cleanup(self, now):
        self.ports_tried.cleanup(now)
