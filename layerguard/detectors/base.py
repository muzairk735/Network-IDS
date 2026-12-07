"""What every detector has in common.

A detector receives packets one at a time through `process()` and returns a
list of Alerts (usually empty). `cleanup()` is called regularly so that it
can forget old information.
"""
import ipaddress

from ..alerts import Alert
from ..layers import LAYER_OF


def network_24(ip: str) -> str:
    """The /24 network an IP belongs to, as text: "192.168.1.57" -> "192.168.1.0/24".

    Used as the "target" of sweeps and scans that hit a whole network. (We assume
    the common home/office size of 256 addresses; see the docs' limitations.)
    """
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def how_long(seconds: float) -> str:
    """A time span in words for alert texts: 0.4 -> "under a second", 5.1 -> "5 seconds"."""
    if seconds < 1:
        return "under a second"
    whole = round(seconds)
    return "1 second" if whole == 1 else f"{whole} seconds"


class Detector:
    attack = ""      # set by each detector, e.g. "port_scan"

    def __init__(self, settings: dict):
        self.settings = settings   # this detector's section of rules.yaml

    @property
    def layer(self) -> str:
        return LAYER_OF[self.attack]

    def process(self, packet) -> list[Alert]:
        raise NotImplementedError

    def cleanup(self, now: float):
        pass

    def make_alert(self, packet, *, severity, rule, target, explanation, count,
                   source_ip=None, source_mac=None) -> Alert:
        return Alert(timestamp=packet.timestamp, attack=self.attack, layer=self.layer,
                     severity=severity, rule=rule, target=target, explanation=explanation,
                     count=count,
                     source_ip=source_ip, source_mac=source_mac)
