# Suricata from a Computer Networks perspective

What Suricata 8.0.3 does with packets, explained through Computer Networks course concepts,
and how LayerGuard compares. Numbers in square brackets point to [sources.md](sources.md);
"(our test)" marks things we measured ourselves.

---

## 1. What Suricata is

Suricata is a free, open-source network IDS and IPS, made by the non-profit Open Information
Security Foundation (OISF) [1]. It can watch a **copy** of the traffic and raise alerts
(IDS), or sit **in the path** of the traffic and drop packets (IPS) [5]. LayerGuard only does
the first.

## 2. Getting packets: capture

*Packet capture* means getting a copy of every packet from the network card, or from a
recorded file, into the program.

| | Suricata | LayerGuard |
|---|---|---|
| From a recording | yes | yes |
| Live, normal speed | through the operating system's fast packet interface (on Linux: *AF_PACKET*, a shared memory ring between the kernel and Suricata) [4] | through the Scapy library, one interface |
| Live, very high speed | special drivers and capture cards (DPDK, AF_XDP, PF_RING, …) [7] | no |
| In the traffic path (can block) | yes, e.g. with the Linux firewall (NFQUEUE) on a router, or as a bridge [5][6] | no |

## 3. Which layers it understands

| Layer (TCP/IP model) | Suricata | LayerGuard |
|---|---|---|
| **Data Link** | decodes Ethernet, VLAN tags and ARP [17]; can *log* ARP (off by default) [18]; **cannot alert on ARP or MAC addresses** (no rule can mention them) [8] | 3 rules: ARP spoofing, MAC flooding, ARP scan |
| **Network** | IPv4, IPv6, ICMP; reassembles fragments | IPv4 and ICMP; no fragment reassembly |
| **Transport** | TCP and UDP, with full connection tracking | TCP flags and ports; tracks handshakes only for the SYN-flood rule |
| **Application** | about 25 protocols, recognised by content (HTTP, DNS, TLS, SSH, SMB, …) [8] | first line of plain web requests, DNS names, SSH connection starts |

**The Data Link gap (our test).** Suricata rejected every rule we wrote for ARP or Ethernet
("protocol arp cannot be used in a signature"). With ARP logging switched on, it recorded an
ARP spoofing attack in full (the router's address claimed by two different devices) and
raised **no alert**. This is by design: Suricata is usually placed where traffic enters a
network through a router, and ARP never crosses a router.

## 4. Putting split traffic back together

* **IP fragmentation.** A packet larger than a link's limit (*MTU*, 1500 bytes on Ethernet) is
  cut into fragments; only the first carries the TCP/UDP header. Attackers fragment on purpose
  so that an IDS looking at single packets never sees the whole thing [30].
* **TCP segmentation.** TCP is a byte stream; the sender may cut data into pieces of any size,
  so an attack word like `<script>` can be split over several packets.
* **What Suricata does:** it keeps fragments until a packet is complete and rebuilds each TCP
  stream in order, *then* checks its rules [7]. Where operating systems would disagree about
  overlapping pieces, it can be told which system each computer runs, so it rebuilds the data
  the way the real receiver would [7][30].
* **LayerGuard** does neither. In our tests (our test) it missed a fragmented port scan and a
  web attack hidden in fragments or tiny TCP pieces; Suricata with our rules caught all three.

## 5. Connections and flows

A **flow** is all packets sharing the same protocol, source and destination address, and
source and destination port. Suricata keeps every flow in a table and follows the TCP state
machine (handshake, established, closing), sequence numbers and window [7]. Rules can say
"only in an established connection, from client to server". If the table fills up, Suricata
switches to an emergency mode with shorter timeouts [7].

LayerGuard keeps no flow table, only counters in short time windows ("which ports did this
source try in the last 10 s?").

## 6. Recognising the application

LayerGuard decides "this is web traffic" from the port number (80 or 8080), like most simple
tools. Suricata looks at the **content**: it recognises HTTP or TLS on any port [7][16]. A
website on port 8000 is invisible to LayerGuard but not to Suricata.

## 7. Speed and design

* Suricata is compiled code that spreads flows over all processor cores, keeping all packets of
  one flow on the same core [2][24], and checks thousands of rules in one pass with a fast
  multi-pattern matcher [7][25].
* LayerGuard is Python on a single core.
* **Measured (our test):** on a file of 262,700 packets, LayerGuard needed 46.4 s and 65 MB;
  Suricata 17–19.5 s and 644–668 MB, of which about 15 s was start-up (loading 53,593
  rules). After start-up Suricata was at least about 8 times faster.

## 8. Where an IDS sits in a network

| Placement | How it gets traffic | Can block? |
|---|---|---|
| **Mirror (SPAN) port** | the switch copies chosen ports' traffic to the IDS | no |
| **Network TAP** | a small device in the cable copies every frame in both directions | no |
| **Inline** (bridge or router) | traffic flows *through* the IDS | yes (IPS) |

Suricata supports all three [5][6]. Two practical points:

* **Which side of NAT.** A sensor outside a NAT router sees only the router's public address
  for every inside computer, so alerts cannot name the inside machine; a sensor inside sees
  the real private addresses.
* **"Home" vs "external".** Suricata's rules use the settings *HOME_NET* (our network) and
  *EXTERNAL_NET* (everyone else) [8]. They must match where the sensor sits. With the default
  settings every private address counts as "home", which is why default Suricata missed our
  attackers inside the LAN (our test, see [comparison.md](comparison.md)).

LayerGuard can only listen passively on one interface (see [modes.md](modes.md)).

## 9. Course topics at a glance

| Course topic | Suricata | LayerGuard |
|---|---|---|
| Ethernet framing, MAC addresses | decoded and loggable, no rules | MAC flooding rule counts source MACs |
| ARP | decoded and loggable, no rules | ARP spoofing and ARP scan rules |
| VLANs | decoded; VLAN part of the flow | not handled |
| IP addressing, subnets, CIDR | rules use CIDR ranges and HOME_NET | Smurf rule computes broadcast addresses from the configured subnets |
| IP fragmentation | reassembled | not reassembled |
| ICMP | type and code checks | ping sweep, ICMP flood, Smurf |
| TCP handshake, flags, states | full connection tracking | port scan, SYN flood, stealth scan (unusual flags) |
| TCP flow and congestion control | window tracked; congestion control not modelled | not modelled |
| UDP | supported | DNS |
| DNS | full parser | DNS tunneling rule |
| HTTP | full parser with normalisation | first request line, decoded once |
| Access control lists | `pass`/`drop` actions work like an ACL; firewall mode drops by default [5] | none (alerts only) |
| Routing and gateways | can run inline on a Linux router [6] | none |
