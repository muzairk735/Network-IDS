"""Names of the 12 attacks and the network layer each one abuses.

Kept in one place so the detectors, the PCAP generator, the dashboard and the
tests all use exactly the same spelling. There are 3 attacks per layer:

  Data Link   : ARP spoofing, MAC flooding, ARP scan
  Network     : ping sweep, ICMP flood, Smurf attack
  Transport   : port scan, SYN flood (single + distributed), stealth scan
  Application : brute-force login, DNS tunneling, web attack
"""

# --- the 4 layers, bottom of the network stack first --------------------------
DATA_LINK = "Data Link"
NETWORK = "Network"
TRANSPORT = "Transport"
APPLICATION = "Application"
LAYERS = [DATA_LINK, NETWORK, TRANSPORT, APPLICATION]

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
    ARP_SPOOF: DATA_LINK, MAC_FLOOD: DATA_LINK, ARP_SCAN: DATA_LINK,
    PING_SWEEP: NETWORK, ICMP_FLOOD: NETWORK, SMURF: NETWORK,
    PORT_SCAN: TRANSPORT, SYN_FLOOD: TRANSPORT, STEALTH_SCAN: TRANSPORT,
    BRUTE_FORCE: APPLICATION, DNS_TUNNEL: APPLICATION, WEB_ATTACK: APPLICATION,
}

ALL_ATTACKS = list(LAYER_OF)   # in stack order, Data Link first
