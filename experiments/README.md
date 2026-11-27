# Phase 3 experiments: LayerGuard vs Suricata

Everything here can be re-run; generated files go to `results/` (tables and charts are
committed, raw logs are git-ignored). Environment and versions: `docs/research/environment.md`.

| File | What it does |
|---|---|
| `make_large_pcap.py` | 10 copies of `mixed.pcap` back to back (262,700 packets) for the speed test |
| `../pcapgen/evasion.py` | the 9 evasion PCAPs (`python -m pcapgen.evasion`) |
| `external_ground_truth.json` | answer key for the public captures (Task 6) |
| `suricata/layerguard_equivalent.rules` | our 27 Suricata rules for 9 of the 12 attacks (Task 3) |
| `suricata/validate_rules.sh` | `suricata -T` check of those rules + the ARP/Ethernet proof; output in `suricata/tests/validation_output.txt` |
| `suricata/et_signature_map.json` | which ET Open signatures we count as which LayerGuard attack (hand-made, with reasons) |
| `run_tools.py` | runs every configuration on every PCAP under `/usr/bin/time -v`, saves alerts in one format |
| `evaluate.py` | Detected / Partial / Missed, false alarms (rules in its docstring) |
| `make_report.py` | `results/summary.md` + `results/charts/*.png` |
| `advisories_summary.py` | counts Suricata security advisories affecting a version |

## Public captures (Task 6): where they come from

Downloaded 25 Nov 2026 into `data/pcaps/external/<name>/` (git-ignored). Re-download:

```bash
E=data/pcaps/external; W=https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures
mkdir -p $E/{smallflows,nmap,ws_http,ws_dns,ws_dhcp,ws_arpstorm}
curl -L -o $E/smallflows/smallFlows.pcap https://s3.amazonaws.com/tcpreplay-pcap-files/smallFlows.pcap
curl -L -o $E/nmap/NMap-Captures.zip     $W/NMap-Captures.zip      # then unzip in $E/nmap
curl -L -o $E/ws_http/http.cap           https://wiki.wireshark.org/uploads/27707187aeb30df68e70c8fb9d614981/http.cap
curl -L -o $E/ws_dns/dns.cap             $W/dns.cap
curl -L -o $E/ws_dhcp/dhcp.pcap          $W/dhcp.pcap
curl -L -o $E/ws_arpstorm/arp-storm.pcap $W/arp-storm.pcap
```

SHA-256 of what we used:
```
77d06d3f33f1a95fb9f2610f20ead8ce978449077d6ba22d4945b85bd48f75d1  smallFlows.pcap
3fac3f99402b5b6a2bc819ce7c9ba4aab58756e3353412a7834bfce02f098305  NMap-Captures.zip
25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d  http.cap
041eeb6f98bb398f1ee8b09651b5b5a84f6a62639f95bf226f9e7b77355d9f28  dns.cap
2471b5420bdac826eecf8f61a2bbb4a3eb20dbfab7c02ff2be502f349f368214  dhcp.pcap
dc101ea9bfda59f56b54bfb949195c3f169032c045b47f98e6952a86933c1b8d  arp-storm.pcap
```
Sources: Wireshark wiki SampleCaptures [39], Tcpreplay sample captures [40]
(numbers refer to `docs/research/sources.md`).

---

## Task 3: the 12 attacks written "the Suricata way"

### What could and could not be expressed

| Attack | Suricata rule? | Why / what is lost |
|---|---|---|
| ARP spoofing | **no** | no `arp` protocol in rule headers, no ARP/MAC keywords. `suricata -T` says: *protocol "arp" cannot be used in a signature*, even with `app-layer.protocols.arp.detection-enabled=yes` (`tests/validation_output.txt`). Suricata 8 can only **log** ARP (EVE `arp` records, off by default) [18][19]. |
| MAC flooding | **no** | same: no Ethernet protocol (*protocol "ether" cannot be used in a signature*), no keyword for source MACs, and `threshold` cannot count distinct values anyway [9]. |
| ARP scan | **no** | same as ARP spoofing. |
| Ping sweep | yes, approximated | counts echo requests per source, **not distinct hosts** (`threshold` counts matches [9]). A source pinging one host 11 times in 10 s looks like a sweep. |
| ICMP flood | yes, equivalent | `itype:8` + `threshold track by_dst`. |
| Smurf | yes, approximated | broadcast addresses must be typed by hand (`[192.168.1.255,255.255.255.255]`); no "broadcast of this CIDR" function. The alert shows the forged victim as source; LayerGuard names the attacker's MAC. |
| Port scan | yes, approximated (2 rules) | (A) counts SYNs per source/target pair, **not distinct ports**, so a busy client opening many connections to one port looks like a scan; (B) counts RST/ACK refusals, which misses filtered ports. |
| SYN flood (incl. distributed) | yes, approximated | a rule fires on the SYN itself, before anyone knows if the handshake completes, so it counts **SYNs, not half-open connections**; `threshold` tracks per IP, not per IP:port. The per-destination count does cover the distributed case. |
| Stealth scan | yes, split into 3 rules | `tcp.flags:0` / `F` / `FPU`; each type has its own counter (LayerGuard adds them together). |
| Brute force SSH | yes, equivalent | SYNs to port 22 per pair, `threshold`. |
| Brute force HTTP | yes, 2 rules + flowbit | marker rule on the login POST (`flowbits:set`, `noalert`), counting rule on the 401/403 answer (`flowbits:isset`, `http.stat_code`) [10]. |
| DNS tunneling | yes, approximated (4 rules) | `bsize`, `pcre`, `entropy`; but `entropy` measures the **whole name**, not one label [11], and each test has its own counter (LayerGuard: one counter for all "suspicious" names). |
| Web attack | yes, equal or better | `http.uri; url_decode; to_lowercase; compress_whitespace; content:...` [13]; works on any port thanks to protocol detection [16]; but one rule per pattern (11 rules). |

### Side by side: one attack per layer

#### L2: ARP spoofing

LayerGuard (`config/rules.yaml`, logic in `layerguard/detectors/arp_spoof.py`):
```yaml
arp_spoof:
  enabled: true
  window_seconds: 300        # remember who claimed an IP for 5 minutes
  max_macs_per_ip: 1         # a normal IP has exactly one MAC
  severity: high
  trusted_bindings: {}       # optional known-good IP -> MAC pairs
```
Suricata: **no rule possible.** Our attempt `alert arp any any -> any any (msg:"TEST ARP rule"; sid:9909001; rev:1;)`
is rejected by `suricata -T`. The nearest Suricata feature is the EVE ARP logger, whose
output another program would have to analyse.

*Note:* readability, length and precision cannot be compared because one side does not exist.
This is the clearest case where LayerGuard's layer-first design covers something Suricata's
rule language does not (Snort 3's `arp_spoof` inspector and Zeek's ARP events do cover it,
see `docs/research/related_work.md`).

#### L3: ICMP flood

LayerGuard:
```yaml
icmp_flood:
  enabled: true
  window_seconds: 5
  max_echo_requests: 50      # = more than 10 pings per second on average
  high_severity_echo_requests: 500
```
Suricata:
```
alert icmp any any -> any any (msg:"LG-EQ L3 ICMP flood: >50 echo requests to one target in 5s"; itype:8; threshold: type both, track by_dst, count 51, seconds 5; classtype:attempted-dos; metadata:lg_attack icmp_flood, lg_layer L3; sid:9900102; rev:1;)
```
*Readability:* both are short; the YAML names its numbers, the rule packs them into one line
of `keyword:value;` pairs. *Length:* 4 YAML lines vs 1 long line. *Precision:* identical logic
("more than 50" = `count 51`). *Flexibility:* the YAML has a second, "high severity"
threshold; Suricata would need a second rule. Suricata can add any other condition (payload
size, TTL, ...) without code; LayerGuard would need a code change.

#### L4: Port scan

LayerGuard:
```yaml
port_scan:
  enabled: true
  window_seconds: 10
  max_distinct_ports: 15
  high_severity_ports: 100
```
Suricata (two approximations):
```
alert tcp any any -> $HOME_NET any (msg:"LG-EQ L4 Port scan (A): >15 SYNs from one source to one target in 10s"; tcp.flags:S,CE; threshold: type both, track by_both, count 16, seconds 10; classtype:attempted-recon; metadata:lg_attack port_scan, lg_layer L4; sid:9900201; rev:1;)
alert tcp $HOME_NET any -> any any (msg:"LG-EQ L4 Port scan (B): >15 RST/ACK refusals from one target to one client in 10s"; tcp.flags:RA,CE; threshold: type both, track by_both, count 16, seconds 10; classtype:attempted-recon; metadata:lg_attack port_scan, lg_layer L4; sid:9900202; rev:1;)
```
*Readability:* the YAML says exactly what it means ("distinct ports"); the rules need a
comment to explain the trick in (B). *Precision:* **lower in Suricata**, because `threshold`
counts packets, not distinct ports [9]. Rule (A) fires on a busy but healthy client; we measured
this on `normal.pcap` (see `results/summary.md`, false alarms). *Flexibility:* Suricata can
restrict to ports, flags, directions freely; LayerGuard's counting is fixed in code.

#### L7: Web attack (SQL injection / XSS)

LayerGuard (patterns, plus decoding in `layerguard/detectors/web_attack.py`):
```yaml
web_attack:
  enabled: true
  http_ports: [80, 8080]
  patterns:
    sql_injection: ["' or 1=1", "' or '1'='1", "union select", "'--", "' --", "'; drop table", "sleep("]
    xss: ["<script", "javascript:", "onerror=", "onload="]
```
Suricata (one of 11 rules, one per pattern):
```
alert http any any -> $HOME_NET any (msg:"LG-EQ L7 Web attack XSS: <script"; flow:established,to_server; http.uri; url_decode; to_lowercase; compress_whitespace; content:"<script"; threshold: type limit, track by_src, count 1, seconds 60; classtype:web-application-attack; metadata:lg_attack web_attack, lg_layer L7; sid:9900508; rev:1;)
```
*Readability:* the YAML list is much easier to read and extend (add one line). *Length:* 11
one-line rules vs one list. *Precision:* Suricata's is at least as good: it inspects the
parsed URI after reassembly, its transforms are explicit, and `alert http` finds HTTP on any
port. A `;` inside text must be escaped (`\;` in `msg`, `|3b|` as hex in `content`); forgetting
it in one `msg` was our one syntax error. (We also wrote `:` as `|3a|` in `content` to be safe;
we did not test whether that was necessary.) *Flexibility:* Suricata can target the exact buffer (URI, header, body, cookie);
LayerGuard searches the whole first packet of the request.
