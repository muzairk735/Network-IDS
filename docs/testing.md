# How we tested LayerGuard and Suricata

The method behind the numbers in [comparison.md](comparison.md) and
[layerguard.md](layerguard.md): what we tested on, how results were scored, on which machine,
and how to repeat it.

---

## 1. Test material

| Set | Contents | Why |
|---|---|---|
| **Main** (15 recordings) | 5 minutes of normal traffic; one recording per attack (13, the SYN flood once from one sender and once from 60); 7 minutes with all 12 attacks mixed in | can each tool detect each attack, and does it stay quiet on normal traffic? |
| **Evasion** (9 recordings) | the same attacks with a hiding trick each: slow, fragmented, split into tiny TCP pieces, encoded twice, mixed case, very many senders, attack already running at start | how easily can an attacker slip past? |
| **Large** (1 recording) | the mixed recording 10 times in a row: 262,700 packets | speed and memory |
| **Public** (11 recordings) | real captures from the Wireshark sample library and the Tcpreplay project, including 6 nmap scans with a published description and one 14,261-packet recording of everyday traffic | real-world behaviour, not just our own synthetic traffic |

All synthetic recordings are made by our own code with private, invented addresses, together
with an **answer key** saying who attacked whom and when.

## 2. How results were scored

For every attack in the answer key, each tool's alerts were compared with it:

| Score | Meaning |
|---|---|
| **Detected** | an alert of the right attack type, during the attack, naming the right attacker (or the right target, when the attacker cannot be known, e.g. all senders are fake) |
| **Partial** | the right attacker but under a different attack name, or the right attack but blaming the wrong computer |
| **Missed** | nothing relevant |
| **False alarm** | an alert that belongs to no attack in the answer key |

Suricata's standard rules do not use LayerGuard's attack names, so we matched the rules that
fired to our attack types by hand. Alerts on the unlabelled real recording were reported as
"to inspect", not counted as false, because we cannot know what that traffic contained.

**Speed and memory** were measured with the Linux tool `time` over the whole program, start-up
included, 5 runs each; the tables give the middle value (median). Start-up cost was measured
separately on a 4-packet file.

## 3. Configurations compared

* **LayerGuard** with its default settings.
* **Suricata default:** version 8.0.3 from Ubuntu, its unchanged default settings, and the
  free *Emerging Threats Open* ruleset version 11342 (53,593 active rules, downloaded 26
  November 2026).
* **Suricata tuned:** the same plus our 27 rules for the 9 attacks that Suricata's rule
  language can express (`experiments/suricata/layerguard_equivalent.rules`). The 3 Data Link
  attacks cannot be written as Suricata rules; Suricata rejected every attempt.
* **Extra check:** Suricata default with one setting changed (any address may be an
  attacker), to see how much the "home network" setting explains.

Suricata's alerts were taken from a single-thread run: with many threads, the order in which
packets are handled varies, and "more than N within W seconds" rules then gave 5 to 9 alerts on
the same file. With one thread the result was the same every time.

## 4. The machine

| Item | Value |
|---|---|
| Computer | laptop, Intel Core i7-1355U, 7.6 GB of memory visible to Linux |
| System | Windows with WSL 2 (Ubuntu 26.04), mirrored networking |
| LayerGuard | Python 3.14, Scapy 2.8 |
| Suricata | 8.0.3 (Ubuntu package); its pattern cache could not be written without administrator rights, so it compiled its rules from scratch at every start |

Power and temperature were not controlled; a repeat of the timings a week later was faster
for every tool, with the same ranking.

## 5. Where the data is

| File | Contents |
|---|---|
| `results/results.csv` | one row per recording, configuration and attack: Detected / Partial / Missed |
| `results/alerts.csv` | every alert of every run |
| `results/performance.csv` | every timing |
| `results/evaluation.json` | the full scoring, with the reason for each verdict |
| `results/charts/` | the charts used in the docs and reports |
| `results/run_log*.txt` | console output of the runs |

The layer names in these files were renamed from "L2 Data Link" style to "Data Link" style
after the runs; no measured value was changed.

## 6. How to repeat it

Suricata must be installed (`sudo apt install suricata suricata-update`). Then, in the project
folder with the virtual environment active:

```bash
python -m pcapgen && python -m pcapgen.evasion && python experiments/make_large_pcap.py
```
```bash
suricata-update -D experiments/suricata/data -o experiments/suricata/data/rules --no-reload
cat experiments/suricata/data/rules/suricata.rules experiments/suricata/layerguard_equivalent.rules \
    > experiments/suricata/data/rules/default_plus_layerguard_equivalent.rules
```
```bash
python experiments/run_tools.py --sets main large --repeat 5
python experiments/run_tools.py --sets evasion external
python experiments/run_tools.py --sets main evasion external --configs suricata_default_extany
python experiments/run_tools.py --sets external --only dhcp.pcap --repeat 5
python experiments/evaluate.py && python experiments/make_report.py
```

These overwrite `results/` (git can bring the originals back: `git restore results`). A newer
ruleset download can change Suricata's results.

**Public recordings** (downloaded 25 November 2026 into `data/pcaps/external/`, not in git):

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

SHA-256 checksums of the files we used:
```
77d06d3f33f1a95fb9f2610f20ead8ce978449077d6ba22d4945b85bd48f75d1  smallFlows.pcap
3fac3f99402b5b6a2bc819ce7c9ba4aab58756e3353412a7834bfce02f098305  NMap-Captures.zip
25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d  http.cap
041eeb6f98bb398f1ee8b09651b5b5a84f6a62639f95bf226f9e7b77355d9f28  dns.cap
2471b5420bdac826eecf8f61a2bbb4a3eb20dbfab7c02ff2be502f349f368214  dhcp.pcap
dc101ea9bfda59f56b54bfb949195c3f169032c045b47f98e6952a86933c1b8d  arp-storm.pcap
```

### What each experiment script does

| Script | Purpose |
|---|---|
| `pcapgen/evasion.py` | makes the 9 evasion recordings |
| `experiments/make_large_pcap.py` | makes the 262,700-packet recording |
| `experiments/run_tools.py` | runs every configuration on every recording, with timing |
| `experiments/evaluate.py` | scores the alerts against the answer keys |
| `experiments/make_report.py` | draws the charts in `results/charts/` |
| `experiments/advisories_summary.py` | counts Suricata security advisories affecting a version |
| `experiments/suricata/validate_rules.sh` | checks our Suricata rules and the Data Link test |
