"""The twelve detectors, one per attack, three per network layer.

To add a new detector later: write a class like the others, then add it to
DETECTOR_CLASSES below together with a section in config/rules.yaml.
"""
from .. import layers as L
from .arp_scan import ArpScanDetector
from .arp_spoof import ArpSpoofDetector
from .brute_force import BruteForceDetector
from .dns_tunnel import DnsTunnelDetector
from .icmp_flood import IcmpFloodDetector
from .mac_flood import MacFloodDetector
from .ping_sweep import PingSweepDetector
from .port_scan import PortScanDetector
from .smurf import SmurfDetector
from .stealth_scan import StealthScanDetector
from .syn_flood import SynFloodDetector
from .web_attack import WebAttackDetector

# config section name -> detector class (in stack order: Data Link, Network, Transport, Application)
DETECTOR_CLASSES = {
    L.ARP_SPOOF: ArpSpoofDetector,          # Data Link
    L.MAC_FLOOD: MacFloodDetector,
    L.ARP_SCAN: ArpScanDetector,
    L.PING_SWEEP: PingSweepDetector,        # Network
    L.ICMP_FLOOD: IcmpFloodDetector,
    L.SMURF: SmurfDetector,
    L.PORT_SCAN: PortScanDetector,          # Transport
    L.SYN_FLOOD: SynFloodDetector,
    L.STEALTH_SCAN: StealthScanDetector,
    L.BRUTE_FORCE: BruteForceDetector,      # Application
    L.DNS_TUNNEL: DnsTunnelDetector,
    L.WEB_ATTACK: WebAttackDetector,
}


def build_detectors(config: dict) -> list:
    """Create every detector that is enabled in the config."""
    return [cls(config[name]) for name, cls in DETECTOR_CLASSES.items()
            if config[name].get("enabled", True)]
