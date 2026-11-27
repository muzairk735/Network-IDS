# Suricata from a Computer Networks perspective

*Phase 3 research notes for the LayerGuard report. Plain English, every claim cited.*
*Numbers in square brackets, e.g. [7], point to `docs/research/sources.md`.
"(our experiment)" means we measured it ourselves; the data is in `results/`.*

Version studied: **Suricata 8.0.3** (the version in Ubuntu 26.04 and the one we run).
Documentation was read at the matching release tag (see sources.md, section A).

---

## 0. What Suricata is, in one paragraph

Suricata is "a high performance Network IDS, IPS and Network Security Monitoring engine",
open source (GPLv2), developed by the non-profit Open Information Security Foundation (OISF)
[1]. Like LayerGuard it watches packets and raises alerts. Unlike LayerGuard it can also sit
*inside* the traffic path and **drop** packets (IPS mode, section 7), it understands many more
protocols, and it is a compiled program (built from source with `./configure` [21]), while
LayerGuard is a Python script run by an interpreter, which is much slower (section 6).

> **IDS vs IPS.** An *Intrusion Detection System* only watches a copy of the traffic and
> raises alerts. An *Intrusion Prevention System* sits in the path of the traffic ("inline")
> and can block it. LayerGuard is IDS-only by design (CLAUDE.md).

---

## 1. Packet capture: how each tool gets packets

*Packet capture* = getting a copy of every packet from the network card (or from a file)
into the program.

| | Suricata 8.0.3 | LayerGuard |
|---|---|---|
| From a file | `pcap-file` capture method (option `-r <path>`): reads one PCAP or a whole directory, optionally "continuous" (watch a folder for new files), BPF filters, checksum checking [3][41] | Scapy `PcapReader`, one file (`layerguard/packet_reader.py`) |
| Live, normal Linux | **AF_PACKET**, "a capture interface to the Linux Kernel" [4] (option `--af-packet`); also libpcap, option `--pcap[=<device>]` "Run in PCAP mode" [41] | Scapy `L2Socket`/`L2ListenSocket` (`open_capture_socket`) |
| Live, high speed | DPDK, AF_XDP, Netmap, PF_RING, Napatech, Myricom, Endace DAG capture cards (chapter list in [7] "Packet Acquisition"; separate pages under `capture-hardware/`) | none |
| Inline (can block) | **NFQUEUE** with iptables (layer 3), IPFW (BSD), AF_PACKET or DPDK bridge (layer 2) [5][6] | not possible (IDS only) |

What this means:

* **AF_PACKET** is a fast kernel interface: the kernel copies packets into a ring buffer
  shared with Suricata, and Suricata can spread packets of different *flows* over several
  threads (`cluster_flow`, hashing by "src ip, src_port, dst ip, dst port, proto, vlan") [7][24].
* **NFQUEUE** works with the Linux firewall (iptables). A rule such as
  `iptables -I FORWARD -j NFQUEUE` sends every forwarded packet to Suricata, which then
  tells the kernel "accept" or "drop" [6]. This is how Suricata becomes an IPS on a Linux
  router.
* **LayerGuard** uses Scapy, which turns every packet into a rich Python object. That is easy
  to read and explain, but slow (section 6). On loopback LayerGuard uses `L2Socket` to skip
  Linux's duplicate "outgoing" copy of each packet (Phase 2.5).

---

## 2. Layer coverage: what each tool understands

### 2.1 Protocols Suricata decodes and parses

* **Layer 2.** Suricata's decoder recognises these Ethernet *EtherTypes* (the field that says
  what is inside a frame): IPv4, IPv6, VLAN (802.1Q), QinQ (802.1ad), 802.1ah, **ARP**, MPLS,
  DCE, VN-Tag, NSH, PPPoE [17]. Anything else raises the decode event
  `ethernet.unknown_ethertype` [17].
* **Layers 3 and 4.** Rules can name `ip`, `tcp`, `udp`, `icmp`, plus `tcp-pkt` (single
  packets) and `tcp-stream` (reassembled stream only) [8]. Header keywords cover IPv4/IPv6
  header fields, IP fragmentation bits (`fragbits`, `fragoffset`), TCP flags, sequence and
  acknowledgement numbers, window, MSS, window scale, ICMP type/code/id/seq [14].
* **Layer 7.** The rule header can name: http (HTTP/1 and HTTP/2), ftp, tls, smb, dns,
  dcerpc, dhcp, ssh, smtp, imap, pop3, modbus, dnp3, enip (these three "disabled by
  default"), nfs, ike, krb5, bittorrent-dht, ntp, rfb, rdp, snmp, tftp, sip, websocket [8].
  The TLS parser "track[s] encrypted SSLv2, SSLv3, TLSv1, TLSv1.1 and TLSv1.2 sessions" [7]
  (it reads the unencrypted handshake; it does not decrypt, section 2.4 of the IS notes).

### 2.2 Can Suricata detect Data Link (L2) attacks such as ARP spoofing?

**Short answer from the documentation: it can *see* and *log* ARP, but its rule language
cannot *alert* on ARP.**

* Suricata decodes ARP frames (EtherType ARP is in the recognised list [17]).
* Suricata 8 has an **ARP logger**: EVE records with `src_mac`, `src_ip`, `dest_mac`,
  `dest_ip`, `opcode` [19]. It is "disabled by default since ARP can generate a large number of
  events" [18].
* But the **rule header protocols** are only `tcp`, `udp`, `icmp`, `ip` and application
  protocols [8]. There is **no `arp` or `ether` protocol** and no rule keyword for ARP fields
  in the 8.0.3 guide (we searched every downloaded page for "arp"; the only hits were the
  logger and the EtherType list).
* Consequence: ARP spoofing, ARP scanning and MAC flooding cannot be written as Suricata
  rules. One could export the ARP log to another program and do the detection there, which
  is exactly what LayerGuard does internally.
* We tested this in Task 3 **(our experiment)**: `suricata -T` rejects `alert arp ...` with
  *protocol "arp" cannot be used in a signature* (and the same for `ether`), even with
  `app-layer.protocols.arp.detection-enabled=yes` (`experiments/suricata/tests/validation_output.txt`).
  With the EVE ARP log switched on, Suricata logged both "192.168.1.1 is-at" answers of an ARP
  spoofing attack (attacker's MAC 16×, router's MAC 14×) and raised no alert
  (`experiments/suricata/tests/arp_logging_output.txt`).

For comparison: **Snort 3** has an `arp_spoof` inspector ("detect ARP attacks and anomalies")
that compares ARP packets against configured IP/MAC pairs and has a rule for "attempted ARP
cache overwrite attack" [36]. **Zeek** generates `arp_request`, `arp_reply` and `bad_arp`
events that a Zeek script can use [34]. So L2 coverage differs between tools by design.

### 2.3 LayerGuard's coverage

LayerGuard only reads Ethernet, ARP, IPv4, TCP, UDP, ICMP, DNS (via Scapy) and the first
line of plain HTTP (`packet_reader.py`). It ignores IPv6, VLAN-specific logic, TLS and every
other protocol, but it **does** have rules for 3 L2 attacks, which Suricata's rules cannot
express.

---

## 3. IP defragmentation and TCP stream reassembly

### 3.1 What they are

* **IP fragmentation.** When an IP packet is bigger than the link's MTU (Maximum
  Transmission Unit, e.g. 1500 bytes on Ethernet), it can be cut into *fragments*. Each
  fragment has the same IP ID and an *offset* saying where its piece belongs. Only the first
  fragment contains the TCP/UDP header. The receiver glues them back together
  (*defragmentation* or *reassembly*) [7]. Attackers fragment on purpose (`nmap -f`) so that
  an IDS that looks at single packets never sees a whole TCP header or a whole pattern [30].
* **TCP segmentation and stream reassembly.** TCP is a *byte stream*: the sender may cut its
  data into segments of any size, and the receiver puts them back in order using the
  sequence numbers. A pattern like `<script>` can therefore be split over two or more
  packets. An IDS must reassemble the stream the same way the receiver does.
* **Ambiguity / overlap.** If two fragments or segments overlap with *different* data,
  different operating systems keep different copies (first one, last one, ...). An IDS that
  chooses differently from the real victim can be fooled. Ptacek and Newsham (1998) called
  these **insertion** attacks (the IDS accepts a packet the victim rejects) and **evasion**
  attacks (the victim accepts a packet the IDS rejects) [30]. Handley, Paxson and Kreibich
  (2001) proposed a *traffic normalizer* that removes ambiguities before the monitor sees the
  traffic [31].

### 3.2 How Suricata handles them

* **Defrag engine.** "Before Suricata is able to inspect these kind of packets accurately,
  the packets have to be reconstructed." Fragments are kept until complete, with a
  timeout of 60 seconds by default, a memory cap (`memcap: 32mb`) and limits on trackers and
  fragments [7].
* **Stream engine.** Two parts: *stream tracking* (connection state, sequence numbers,
  TCP window) and *reassembly* ("reconstructs the flow as it used to be") [7]. Reassembly
  depth is 1 MB per stream by default; reassembled data is inspected "in chunks" whose size
  is randomised "to avoid making the borders predictable" [7]. In IDS mode data is inspected
  after it has been acknowledged by the receiver; in IPS mode immediately, in a sliding window
  [5][7].
* **Overlaps.** Suricata can check for "resending different data on the same sequence
  number" (`check-overlap-different-data`) [7]. In IPS mode, overlapping data that differs from
  the first copy is **rewritten** on the wire to match the first data [5], which is a form of
  normalization as proposed in [31].
* **Target-based policies.** `host-os-policy` lets the operator say which operating system
  each IP range runs (windows, bsd, linux, solaris, macos, ...), "so Suricata knows how to
  process fragmented packets and streams" [7]. The HTTP parser has a similar idea,
  *personalities* (IDS, Apache, IIS versions) [7].

### 3.3 LayerGuard

LayerGuard has **neither** defragmentation nor stream reassembly: every packet is judged
alone. Our own test (Scapy, before writing any experiment) showed that when a SYN is cut
into 8-byte fragments, Scapy does not even recognise the first fragment as TCP, so LayerGuard
sees no TCP packet at all **(our experiment: evasion test E2)**. Measured result
**(our experiment, Task 5)**: LayerGuard missed the fragmented port scan (E2), the web attack in
IP fragments (E3) and the web attack in 8-byte TCP segments (E6); Suricata with our rules
detected all three, because it reassembles fragments and streams before matching. Details:
`results/summary.md`, `docs/research/findings.md`.

---

## 4. Flow tracking and TCP connection state

* A **flow** is all packets with the same tuple "(protocol, source IP, destination IP,
  source-port, destination-port)" [7]. Suricata keeps every flow in a hash table with a memory
  cap, pre-allocates 10,000 flows, and enters an **emergency mode** with shorter time-outs
  when memory runs out; the documentation notes that attackers can try to overload the engine
  by sending "a lot of packets with different tuples" [7].
* The **stream engine** tracks the TCP state machine (handshake, established, closing),
  sequence numbers and window [7]. Rules can require a state with the `flow` keyword, e.g.
  `flow:established,to_server` [10]. `midstream: false` (default) means Suricata does not pick
  up TCP sessions whose handshake it did not see [7].
* **LayerGuard** has no flow table. It only remembers counters per (source, target) inside
  sliding time windows (`layerguard/tracker.py`). Its SYN-flood rule approximates "half-open"
  connections by counting SYNs that are not followed by the client's ACK inside the window,
  which is a tiny, special-purpose piece of connection tracking.

---

## 5. Application-layer protocol detection

Most IDSs decide "this is HTTP" from the port number (80). Suricata instead detects the
protocol from the **content**: "pattern based protocol detection" with a fallback to
"probing parsers" that only run on configured `detection-ports` [7]. For TLS, "the pattern
based protocol detection is port independent" [7]. A rule can test the result with
`app-layer-protocol`, e.g. the documented example rule alerts on "non-HTTP traffic over HTTP
standard port" [16]. Detection can fail or give up ("bail out"), which rules can also see
(`app-layer-protocol:failed`, event `applayer_mismatch_protocol_both_directions`) [16].

LayerGuard is purely port-based: HTTP rules look only at ports 80/8080 (`config/rules.yaml`,
`web_attack.http_ports`, `brute_force.services`), DNS only at port 53. HTTP on port 8000
would be invisible to it.

---

## 6. Architecture and performance

* **Threads and runmodes.** Suricata is built from *threads*, *thread-modules* (decode,
  detect, output, ...) and *queues*; the arrangement is the *runmode* [2]. `workers` "performs
  the best": each thread runs the full pipeline and the capture method spreads flows over the
  threads. `autofp` is used "for processing PCAP files, or in case of certain IPS setups
  (like NFQ)": capture-and-decode threads hand packets to flow-worker threads. `single` has
  one thread and is "mostly useful during development" [2]. Packets are given to threads by a
  hash of the flow tuple so that all packets of one flow go to the same thread [2][24].
* **Fast pattern matching.** Suricata picks one pattern per rule for a *multi-pattern matcher*
  (MPM), so it can test thousands of rules in one pass; on x86_64 "hs (Hyperscan) should be
  used for best performance" [7][25]. Hyperscan is Intel's high-performance regular-expression
  library [25].
* **Hardware issues.** For multi-queue NICs, Receive Side Scaling must keep both directions of
  a flow on the same queue, otherwise packet order becomes unpredictable [24].
* **LayerGuard** is single-threaded Python: every packet is decoded by Scapy into Python
  objects and passed through 12 detectors in turn (`layerguard/engine.py`). This is simple
  and explainable, but much slower **(our experiment, Task 4)**: 262,700 packets took
  LayerGuard 46.4 s (median of 5) and Suricata 17.0–19.5 s *including* about 15 s of
  start-up; Suricata used about 10 times more memory (644–668 MB vs 65 MB). Details:
  `results/summary.md`.

Why Suricata is faster, in short: compiled code instead of an interpreter, many CPU cores at
once, kernel-level capture (AF_PACKET rings, AF_XDP, DPDK), and a multi-pattern matcher that
checks all rules together instead of one by one.

---

## 7. Deployment: where an IDS/IPS sits in a network

General background (standard networking, not Suricata-specific):

* **SPAN / mirror port.** A switch copies the traffic of chosen ports or VLANs to one
  "monitor" port where the IDS listens. Cheap, but the switch may drop copies under load.
* **Network TAP.** A small hardware device placed in a cable that copies every frame in both
  directions to the IDS. More reliable than SPAN; the IDS stays invisible.
* **Inline.** The sensor is *in* the cable path (a bridge at L2, or a router at L3), so it can
  drop packets: this is IPS mode.

What Suricata documents:

* IPS mode "is generally used inline"; inline operation is "either on layer 2 (bridge, for
  example using AF_PACKET or DPDK) or on layer 3 (routing, for example in NFQueue or IPFW)"
  [5]. On a Linux gateway, `iptables -I FORWARD -j NFQUEUE` protects machines behind it; on a
  single host, the INPUT and OUTPUT chains are used [6].
* Inline mode changes behaviour: stream data is inspected immediately in a sliding window,
  HTTP bodies are inspected "in a sliding manner", and **exception policies** (what to do when
  a memory cap is hit or a parser fails) default to **drop** "to make sure rules cannot be
  bypassed" [5][23]. A separate **firewall mode** has a default-drop policy [5].
* **VLANs.** Flows include the VLAN ID ("src ip, src_port, dst ip, dst port, proto, vlan" for
  AF_PACKET `cluster_flow`), "inner" cluster types use the innermost addresses, and rules can
  match `vlan.id` [7][26].
* **NAT.** (Our reasoning, not from the Suricata docs.) A sensor placed *outside* a NAT router
  only sees the router's public address for all inside hosts, so alerts cannot name the inside
  machine; a sensor *inside* sees real private addresses. Rules use `$HOME_NET` /
  `$EXTERNAL_NET` variables set in suricata.yaml [8], so their values must match the side of
  the NAT the sensor is on.
* **LayerGuard** can only be a passive IDS on one interface (`--live eth0`) or read files.

---

## 8. Mapping to our Computer Networks course topics

| Course topic | Where it appears in Suricata | Where it appears in LayerGuard |
|---|---|---|
| **Framing / Ethernet** | Ethernet decoder, EtherType list, `ethernet.unknown_ethertype` event [17]; optional MAC addresses in EVE (`ethernet: yes`) [18] | reads Ethernet src/dst MAC for every packet; MAC flood rule counts source MACs |
| **MAC sublayer** | MAC addresses only logged, no rules on them [18][8] | 3 L2 detectors (ARP spoof, MAC flood, ARP scan) |
| **ARP** | decoded and loggable, not alertable [17][18][19] | ARP spoof (IP claimed by >1 MAC), ARP scan |
| **VLANs** | VLAN/QinQ decoding, `vlan.id` keyword, VLAN in flow hash [17][26][7] | not handled |
| **IP addressing, subnetting, CIDR** | rule headers use CIDR, negation and groups (`[10.0.0.0/24, !10.0.0.5]`), `$HOME_NET` [8]; host-os-policy per subnet [7] | Smurf rule computes broadcast addresses from `local_networks` CIDRs; ping sweep reports a /24 |
| **IP fragmentation** | defrag engine, `fragbits`, `fragoffset` [7][14] | none (evasion test E2/E3) |
| **ICMP** | `itype`, `icode`, `icmp_id`, `icmp_seq` [14] | ping sweep, ICMP flood, Smurf |
| **TCP (handshake, flags, states)** | stream engine, `flow:established`, `tcp.flags` incl. NULL (`0`) [7][10][14] | port scan, SYN flood, stealth scan (flag combinations) |
| **TCP flow control** (receiver window) | the stream tracker keeps "the TCP window" and window scaling (`tcp.wscale` keyword) [7][14]; a 2026 advisory: "window scale above 14 treated as 0, leading to detection bypass" [28] | not modelled |
| **TCP congestion control** | not modelled; only the ECN-related flags CWR/ECE are visible in `tcp.flags` [14] | not modelled |
| **UDP** | `udp` rules, `udp.hdr` [8][14] | DNS rules, MAC flood frames |
| **ACLs** | `pass`/`drop`/`reject` actions behave like an access list; firewall mode is default-drop [8][5] | none (alerts only) |
| **NAT** | `$HOME_NET` must match sensor placement (our reasoning, section 7) | same limitation |
| **DNS** | DNS parser, `dns.query` sticky buffer [8][27] | DNS tunnel rule (name length, label length, entropy, rate) |
| **HTTP** | libhtp parser, normalized `http.uri`, `http.uri.raw`, personalities [7][12] | first line of plain HTTP, URL-decode + lower-case, ports 80/8080 |
| **Routing / gateways** | NFQUEUE on the FORWARD chain of a Linux router [6] | none |
