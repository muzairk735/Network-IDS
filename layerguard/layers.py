"""Names of the 4 attacks and the network layer each one abuses.

Kept in one place so the detectors, the PCAP generator and the tests all use
exactly the same spelling.
"""

ARP_SPOOF = "arp_spoof"
PORT_SCAN = "port_scan"
SYN_FLOOD = "syn_flood"
BRUTE_FORCE = "brute_force"

LAYER_OF = {
    ARP_SPOOF: "L2 Data Link",
    PORT_SCAN: "L3/L4 Network/Transport",
    SYN_FLOOD: "L4 Transport",
    BRUTE_FORCE: "L7 Application",
}

ALL_ATTACKS = list(LAYER_OF)
