# Related work: other well-known IDS tools

*Short notes for the report's "related work" paragraph. Numbers point to
`docs/research/sources.md`.*

## Snort 3

Snort calls itself "the world's foremost open source IPS" [35]. Snort 3 is a redesign in C++
with threading, shared memory and "200+ plugins" [35]. Its rules have the same overall shape
as Suricata's (header plus options such as `msg`, `sid`, `classtype`, `content`, HTTP buffers)
[37]. The two languages are so close that Suricata's guide has a page listing "the major
differences between Suricata and Snort that apply to rules and rule writing" (compared with
Snort 2.9) [44].

Two Snort 3 *inspectors* (built-in detection modules, not rules) are directly relevant to
LayerGuard [36]:

* **`arp_spoof`**: "detect ARP attacks and anomalies". It is configured with known
  `hosts[].ip` / `hosts[].mac` pairs and has rules such as 112:4 "attempted ARP cache
  overwrite attack" and 112:2 "ethernet/ARP mismatch for source hardware address". This is
  the same idea as LayerGuard's optional `arp_spoof.trusted_bindings`.
* **`port_scan`**: "detect various ip, icmp, tcp, and udp port or protocol scans", with scan
  types `portscan`, `portsweep`, `decoy_portscan` and `distributed_portscan`.

So Snort covers some L2 and scan behaviour with dedicated modules, where Suricata 8.0.3 has no
ARP rule support (see `suricata_cn_analysis.md` 2.2) and handles scans with threshold rules.

## Zeek (formerly Bro)

Zeek describes itself as "a powerful framework for network traffic analysis and security
monitoring" [33]. Its key features are protocol analyzers "enabling high-level semantic
analysis at the application layer", a "domain-specific scripting language" so that it "is not
restricted to any particular detection approach", and being "highly stateful", keeping "a
high-level archive of a network's activity" [33]. Instead of matching signatures, Zeek mainly
produces detailed logs and lets scripts decide what is suspicious.

For L2, Zeek's ARP analyzer generates the events `arp_request`, `arp_reply` and `bad_arp`
(the latter for ARP packets "with non-standard hardware address formats or hardware addresses
that do not match the originator of the packet") [34]. A Zeek script can therefore implement
an ARP-spoofing rule like LayerGuard's. (We did not install or test Zeek.)

## Where LayerGuard fits

| | Suricata | Snort 3 | Zeek | LayerGuard |
|---|---|---|---|---|
| Main approach | signatures + protocol anomalies | signatures + inspectors | logs + scripts | 12 threshold rules |
| L2 (ARP) | decode/log only | `arp_spoof` inspector | ARP events for scripts | 3 detectors |
| Scan detection | threshold rules | `port_scan` inspector | scripts | distinct-port/host counting |
| Can block | yes (IPS) | yes (IPS) | no | no |
| Explanation for beginners | rule `msg` | rule `msg` | logs | plain-English sentence + layer |
