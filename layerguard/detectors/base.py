"""What every detector has in common.

A detector receives packets one at a time through `process()` and returns a
list of Alerts (usually empty). `cleanup()` is called regularly so that it
can forget old information.
"""
from ..alerts import Alert
from ..layers import LAYER_OF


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
