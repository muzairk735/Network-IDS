"""Names of the 12 attacks and the network layer each one abuses.

Kept in one place so the detectors, the PCAP generator, the dashboard and the
tests all use exactly the same spelling. There are 3 attacks per layer:

  L2 Data Link   : ARP spoofing, MAC flooding, ARP scan
  L3 Network     : ping sweep, ICMP flood, Smurf attack
  L4 Transport   : port scan, SYN flood (single + distributed), stealth scan
  L7 Application : brute-force login, DNS tunneling, web attack

(Phase 1 labelled the port scan "L3/L4 Network/Transport". With three attacks per
layer it now sits with the other TCP attacks under L4 Transport: ports are a
transport-layer idea.)
"""

# --- the 4 layers, bottom of the network stack first --------------------------
L2 = "L2 Data Link"
L3 = "L3 Network"
L4 = "L4 Transport"
L7 = "L7 Application"
LAYERS = [L2, L3, L4, L7]

# --- the 12 attacks -------------------------------------------------------------
ARP_SPOOF = "arp_spoof"
MAC_FLOOD = "mac_flood"
ARP_SCAN = "arp_scan"

PING_SWEEP = "ping_sweep"
ICMP_FLOOD = "icmp_flood"
SMURF = "smurf"

PORT_SCAN = "port_scan"
SYN_FLOOD = "syn_flood"
STEALTH_SCAN = "stealth_scan"

BRUTE_FORCE = "brute_force"
DNS_TUNNEL = "dns_tunnel"
WEB_ATTACK = "web_attack"

LAYER_OF = {
    ARP_SPOOF: L2, MAC_FLOOD: L2, ARP_SCAN: L2,
    PING_SWEEP: L3, ICMP_FLOOD: L3, SMURF: L3,
    PORT_SCAN: L4, SYN_FLOOD: L4, STEALTH_SCAN: L4,
    BRUTE_FORCE: L7, DNS_TUNNEL: L7, WEB_ATTACK: L7,
}

ALL_ATTACKS = list(LAYER_OF)   # in stack order, L2 first
