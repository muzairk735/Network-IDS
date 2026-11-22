"""The four detectors, one per attack. Each is labelled with its network layer.

To add a new detector later: write a class like the others, then add it to
DETECTOR_CLASSES below together with a section in config/rules.yaml.
"""
from ..layers import ARP_SPOOF, BRUTE_FORCE, PORT_SCAN, SYN_FLOOD
from .arp_spoof import ArpSpoofDetector
from .brute_force import BruteForceDetector
from .port_scan import PortScanDetector
from .syn_flood import SynFloodDetector

# config section name -> detector class
DETECTOR_CLASSES = {
    ARP_SPOOF: ArpSpoofDetector,
    PORT_SCAN: PortScanDetector,
    SYN_FLOOD: SynFloodDetector,
    BRUTE_FORCE: BruteForceDetector,
}


def build_detectors(config: dict) -> list:
    """Create every detector that is enabled in the config."""
    return [cls(config[name]) for name, cls in DETECTOR_CLASSES.items()
            if config[name].get("enabled", True)]
