"""MAC flooding detector (Layer 2, Data Link).

Background: a network switch keeps a table "which MAC address is behind
which of my ports" (the MAC table, or CAM table). It learns the table from
the SOURCE MAC of every frame it sees. The table has limited room. A MAC
flooding tool (e.g. "macof") sends thousands of frames, each with a new, made-
up source MAC. When the table is full, many switches fall back to sending
every frame out of every port, like an old "hub", so the attacker can now
eavesdrop on everyone's traffic.

Rule: more than `max_new_macs` different source MAC addresses appear within
`window_seconds`. A normal LAN has a few dozen devices, so a few dozen MACs.

Who is the attacker? Every flood frame carries a fake MAC (and fake IPs), so
we can't name one. The alert's source stays empty ("unknown (spoofed?)").
"""
from ..layers import MAC_FLOOD
from .base import Detector

TARGET = "switch MAC table"


class MacFloodDetector(Detector):
    attack = MAC_FLOOD

    def __init__(self, settings):
        super().__init__(settings)
        self.window_seconds = settings["window_seconds"]
        self.max_macs = settings["max_new_macs"]
        self.severity = settings["severity"]
        self.last_seen = {}   # source MAC -> time we last saw it

    def process(self, packet):
        mac, now = packet.src_mac, packet.timestamp
        if not mac:
            return []
        previous = self.last_seen.get(mac)
        self.last_seen[mac] = now
        if previous is not None and previous > now - self.window_seconds:
            return []         # a MAC we saw recently: nothing new, nothing to check
        # A MAC that is new within the window: how many different MACs now?
        recent = sum(1 for t in self.last_seen.values() if t > now - self.window_seconds)
        if recent <= self.max_macs:
            return []
        return [self.make_alert(
            packet, severity=self.severity, target=TARGET, count=recent,
            rule=f"mac_flood.new_macs: more than {self.max_macs} different source MACs "
                 f"within {self.window_seconds}s",
            explanation=f"{recent} different device addresses appeared within "
                        f"{self.window_seconds} seconds, far more than a real network has. "
                        f"Someone is flooding the switch with fake devices so that it "
                        f"starts leaking everyone's traffic.")]

    def cleanup(self, now):
        for mac in [m for m, t in self.last_seen.items() if t <= now - self.window_seconds]:
            del self.last_seen[mac]
