# LayerGuard Phase 1: a plain-English explanation

This document explains what was built in Phase 1, how it works, and where its limits
are. It assumes no prior knowledge of intrusion detection. All numbers in it come from
real runs of the code (see "Where the numbers come from" at the end).

---

## 0. Words you need first

| Term | Meaning |
|---|---|
| **Packet** | A small chunk of data sent over a network. Everything online (web pages, logins, video) is split into packets. |
| **PCAP** | A file that stores a recording of packets ("packet capture"). Wireshark, Suricata and Scapy all read it. |
| **IDS** | Intrusion Detection System: a program that watches packets and raises *alerts* when it sees signs of an attack. It does **not** block anything. |
| **Layer** | Networking is organised in layers, each with its own job. We use: **L2 Data Link** (local delivery by MAC address), **L3 Network** (IP addresses, routing), **L4 Transport** (TCP/UDP, ports), **L7 Application** (the program's own language, e.g. HTTP or SSH). |
| **MAC address** | The hardware address of a network card, e.g. `02:00:00:00:00:20`. Used for delivery *inside* a local network (L2). |
| **IP address** | The logical address of a device, e.g. `192.168.1.20` (L3). |
| **Port** | A number that says which program on a device should get the packet: SSH = 22, web = 80 (HTTP) and 443 (HTTPS), DNS = 53. Think of an IP as a building and a port as a door number. |
| **TCP** | A transport protocol that makes a reliable "conversation". It starts with a 3-step **handshake**: `SYN` → `SYN/ACK` → `ACK`. |
| **TCP flags** | Little on/off markers in every TCP packet: **S**YN (start), **A**CK (acknowledge), **F**IN (finish), **R**ST (hang up/refuse), **P**SH (push data). |
| **ARP** | The L2 protocol a device uses to ask "who has IP 192.168.1.1?" and get the answer "it's at MAC 02:…:01". |
| **Sliding time window** | "Only look at the last N seconds." As time moves on, old events fall out of the window and are forgotten. |
| **Threshold rule** | "If a count goes over X within the window, raise an alert." Every rule in LayerGuard is like this. |
| **False alarm (false positive)** | An alert for something that is actually harmless. |
| **Missed attack (false negative)** | A real attack that raised no alert. |
| **Ground truth** | The official answer key: which attacks really are in each PCAP, who did them, and when. |

---

## 1. What each file does

```
CLAUDE.md                 project rules (so every future AI session follows them)
README.md                 how to install and run
requirements.txt          the 3 libraries: scapy, PyYAML, pytest
pytest.ini                tells pytest where the tests are
config/rules.yaml         EVERY threshold and time window. Edit this to tune the IDS.

layerguard/               the IDS itself
  __main__.py             the command line: --pcap FILE or --live INTERFACE
  config.py               loads rules.yaml and stops with a clear message if a setting is missing
  layers.py               the 4 attack names and which layer each belongs to
  packet_reader.py        reads PCAP / live packets; turns each one into a simple PacketInfo record
  tracker.py              the "memory": SlidingWindow and HalfOpenTracker
  detectors/
    base.py               what all detectors share (makes Alert objects)
    arp_spoof.py          L2 detector
    port_scan.py          L3/L4 detector
    syn_flood.py          L4 detector
    brute_force.py        L7 detector
  alerts.py               the Alert record + the anti-spam AlertThrottle
  engine.py               sends every packet through every detector, forwards alerts to outputs
  output.py               prints alerts in the terminal
  storage.py              saves alerts in SQLite (data/alerts.db)

pcapgen/                  makes the fake test traffic (never sent on a network)
  hosts.py                the fake network: router, server, 5 clients, 5 attackers
  traffic.py              building blocks: a full TCP conversation, a DNS lookup, an ARP exchange...
  normal.py               harmless traffic, including deliberate "traps" (see section 3)
  attacks.py              the 4 attacks; each also returns its ground-truth entry
  __main__.py             writes all 6 PCAPs + data/ground_truth.json

data/ground_truth.json    the answer key (committed to git)
data/pcaps/*.pcap         the generated recordings (NOT in git; rebuild with python -m pcapgen)
tests/                    37 automated tests (see section 6)
```

---

## 2. How a packet travels through the program

```
 PCAP file ──► read_pcap()  ─┐
                             ├─► extract_info() ──► PacketInfo ──► Engine.process()
 eth0 (live) ► capture_live()┘                                         │
                                                ┌──────────────────────┼──────────────────────┐
                                                ▼            ▼         ▼            ▼
                                         ArpSpoof     PortScan    SynFlood    BruteForce   (each updates
                                         Detector     Detector    Detector    Detector      its own memory)
                                                └────────── list of Alerts ────────┘
                                                               │
                                                    AlertThrottle (anti-spam):
                                                    new?  ──► yes ──► TerminalPrinter + AlertStore (SQLite)
                                                          └─► no  ──► just count it on the earlier alert
```

Step by step:

1. **Reading.** `read_pcap()` opens the file with Scapy's `PcapReader`, which reads one packet
   at a time, so even huge files use little memory. In live mode, Scapy's `sniff()` hands
   us each packet as it arrives.
2. **Extracting.** `extract_info()` copies only what we need into a flat `PacketInfo`:
   timestamp, MACs, IPs, protocol, ports, TCP flags, ARP fields, and, if the TCP data
   starts like HTTP, the HTTP method, path and status code. The detectors never touch
   Scapy objects, which keeps them simple.
3. **Detecting.** The engine gives the `PacketInfo` to all four detectors. Each one ignores
   packets that don't concern it (the ARP detector ignores TCP, and so on), updates its
   sliding windows, and checks its threshold.
4. **Anti-spam.** Once a rule fires, it would fire again on every following attack packet
   (the SYN flood rule fired on ~1400 packets). The `AlertThrottle` reports only the
   **first** one. Repeats with the same *(attack, attacker, target)* within
   `repeat_suppress_seconds` (60 s) are counted on that first alert, and if a repeat
   measured a bigger number (for example "1000 ports" instead of "16") the alert is
   updated to that **peak** value.
5. **Output.** New alerts are printed immediately and saved to SQLite immediately. At the
   end, the final repeat counts and peak values are written to the database and a
   summary is printed.
6. **Housekeeping.** Every `cleanup_interval_seconds` (30 s of packet time) each detector
   deletes entries that have fallen out of its window, so memory doesn't grow forever.

**Time** always comes from the packet's own timestamp, not the computer's clock. That is
why analysing the same PCAP always gives exactly the same result.

### What an alert contains
time · attack name · layer · source (IP and/or MAC) · target · severity (low/medium/high) ·
the rule that fired (with its thresholds) · a one-line explanation · peak measured value ·
how many repeats were grouped. Example from `mixed.pcap`:

```
[MEDIUM] 2026-11-02T09:01:40.075002+00:00  PORT_SCAN  (L3/L4 Network/Transport)
    source : 192.168.1.70 / de:ad:be:ef:00:70
    target : 192.168.1.10
    rule   : port_scan.distinct_ports: more than 15 ports within 10s
    why    : 192.168.1.70 tried 16 different ports on 192.168.1.10 in 0.1 seconds.
```
It is printed the moment the 16th port is touched. In the final summary and in the database,
the same alert reads "tried 1000 different ports on 192.168.1.10 in 5.0 seconds" with
severity **high**, and records 984 grouped repeats.

(The **low** severity level exists in the format but no Phase 1 rule uses it yet.)

---

## 3. The four attacks

For each attack: what it is, what it looks like in the packets, the rule that catches
it, and why the thresholds were chosen. "Normal peak" means the highest value measured
on `normal.pcap`, which is 300 seconds of busy, harmless traffic that deliberately
contains "traps".

### 3.1 ARP spoofing (L2 Data Link): `detectors/arp_spoof.py`

**What it is.** ARP has no security: any device can announce "IP X is at my MAC". An
attacker tells the victim "the router (192.168.1.1) is at *my* MAC" and tells the router
"the victim is at *my* MAC". Now both send their traffic through the attacker, a
*man-in-the-middle*.

**In the traffic** (`arp_spoof.pcap`): normal ARP shows `192.168.1.1 is-at 02:00:00:00:00:01`.
Then, every 2 seconds for 30 seconds, `de:ad:be:ef:00:66` sends replies saying
`192.168.1.1 is-at de:ad:be:ef:00:66` and `192.168.1.20 is-at de:ad:be:ef:00:66`.

**Rule** (`arp_spoof` in rules.yaml): *an IP address claimed by more than 1 different MAC
within 300 seconds → high severity.*
- The first MAC seen for an IP is assumed to be the real one; any **other** MAC claiming it
  is the suspect. The alert is raised only on packets *sent by the suspect*. When the real
  router speaks again later, its honest packet does not raise another alert. (An early
  version did raise one, and `mixed.pcap` got 5 extra late alerts; this was fixed.)
- Optional `trusted_bindings` lets you write down known-good pairs (e.g. your router).
  Anyone else claiming those IPs is flagged even if the attacker spoke first.
- Packets with sender IP `0.0.0.0` are ignored. These are **ARP probes**: a new device asking
  "is this IP free?" before using it (normal behaviour, RFC 5227). `normal.pcap` has
  two devices doing this. Without this exception, "0.0.0.0 claimed by 2 MACs" would be
  a false alarm.

**Why these numbers.** One IP = one MAC is how a healthy LAN works, so the threshold is 1.
The window of 300 s is long because ARP lies are rare and slow (one every few seconds is
enough to keep a victim poisoned), so we want a long memory. *Normal peak: 1 MAC per IP.*

### 3.2 Port scan (L3/L4 Network/Transport): `detectors/port_scan.py`

**What it is.** Before attacking, an attacker "knocks on doors" to find which services are
running: they send a connection request to port 1, 2, 3, … and see which ones answer.

**In the traffic** (`port_scan.pcap`): `192.168.1.70` sends a SYN to ports 1–1000 of
`192.168.1.10` in random order, 200 per second (like `nmap -sS`). Open ports (22, 80, 443)
answer SYN/ACK and the scanner hangs up with RST; closed ports answer RST/ACK.

**Rule** (`port_scan`): *one source sends connection-opening TCP packets to more than 15
different ports of one target within 10 seconds → medium; 100 or more ports → high.*

We only count TCP packets **without the ACK flag**. In a real TCP conversation every
packet after the first carries ACK, so no-ACK packets are conversation openers (SYN) or
the odd probe packets of stealth scans (FIN, NULL, Xmas). This matters because
*servers reply to many different client ports*. A web server answering a browser's 40
connections sends packets to 40 different client ports. On `normal.pcap`, a naive rule
that counted ports on *all* TCP packets measured **40 ports in 10 s** and would have
raised a false alarm. Our rule measured **5**.

**Why these numbers.** The busiest legitimate case in normal.pcap is an admin checking 5
services on the server (**normal peak: 5 ports**). 15 gives a 3× safety margin. For
comparison, nmap's "polite" timing (one probe per 0.4 s) still reaches 25 ports in 10 s
and would be caught.

### 3.3 SYN flood (L4 Transport): `detectors/syn_flood.py`

**What it is.** When a server receives a SYN it replies SYN/ACK and *reserves memory*
while waiting for the final ACK. The connection is **half-open** during this wait. A SYN
flood sends thousands of SYNs and never sends the final ACK, so the server's waiting
room fills up and real users can't connect (a denial of service).

**In the traffic** (`syn_flood.pcap`): `192.168.1.80` sends 1500 SYNs to `192.168.1.10:80`
in 5 seconds from random source ports. The server answers every one with SYN/ACK; the
attacker never answers back.

**Rule** (`syn_flood`): *more than 100 half-open connections to one target IP:port within
5 seconds → medium; 500 or more → high.* `HalfOpenTracker` records each SYN and removes it
when the client's final ACK (or an RST) arrives. Only the ones still waiting are counted.

Counting half-open connections instead of SYNs is the important choice. `normal.pcap`
contains a **busy moment**: 150 real connections to the web server in 4 seconds. A naive
"more than 100 SYNs" rule measured **150** and would have raised a false alarm. Since every
one of those handshakes completes within milliseconds, our rule measured at most
**4 half-open** (**normal peak: 4**).

The tracker key is the target **IP and port**, not just the IP. A port scan sends one
SYN to each of many ports, and that must not look like a flood of one port.

**Who is the attacker?** Real floods often fake ("spoof") their source IP. If one IP sent at
least half of the half-open connections, it is named as the source. Otherwise the alert
says "from N different source IPs, possibly spoofed" and leaves the source IP empty.
The attack is still detected, because the rule only needs the target.

**Why these numbers.** 100 is 25× the normal peak, and the synthetic flood (300 SYN/s)
crosses it in a third of a second. 5 s is short because floods are fast and loud, and a
short window means old half-open entries are forgotten quickly.

### 3.4 Brute-force login (L7 Application): `detectors/brute_force.py`

**What it is.** A program guesses passwords over and over against a login service.

**In the traffic** (`brute_force.pcap`):
- **SSH**: `192.168.1.90` opens 30 connections to `192.168.1.10:22`, one every 2 s, each a
  full SSH conversation (tools like Hydra use a new connection per guess).
- **Web**: `192.168.1.91` sends 25 `POST /login` requests, one every 2 s, and each gets
  `HTTP/1.1 401 Unauthorized`.

**Rules** (`brute_force.services` in rules.yaml), per source → server → service:
- `ssh`: SSH is encrypted, so we can't see passwords or failures. We count **new TCP
  connections to port 22** instead. *More than 10 within 60 s → medium; 30 or more → high.*
- `http-login`: HTTP is readable. We remember each `POST` to a login path (`/login`,
  `/wp-login.php`, `/admin/login`) and look at the server's reply **on the same
  connection**. If the status code is a failure (401 or 403) it counts as one failed login.
  *More than 10 failed logins within 60 s → medium; 30 or more → high.* Successful logins
  (e.g. `302` redirect) are not counted.

**Why these numbers.** In `normal.pcap`, a user mistypes their password 3 times before
succeeding (**normal peak: 3 failed web logins**), and another user logs in to SSH twice,
2 minutes apart (**normal peak: 1 SSH connection per 60 s**). More than 10 per minute is
far beyond human typing speed but easy for a tool. For comparison, the widely used tool
fail2ban by default reacts to 5 failures in 10 minutes. Our SSH rule is looser because it
counts *connections*, not failures, and legitimate scripts (git, backups) may open several
SSH connections.

The SSH attack (30 attempts) reaches "high"; the web attack (25 attempts) stays "medium"
because 25 < 30.

---

## 4. The synthetic data and the ground truth

`python -m pcapgen` builds 6 PCAPs from code using fixed random "seeds", so everyone gets
**byte-identical** files (checked by comparing two separate runs). All addresses are private
(`192.168.1.x` for the LAN, `10.10.0.x` for pretend internet servers) and all MACs are fake:
`02:00:00:00:00:xx` for normal devices and `de:ad:be:ef:00:xx` for attackers.

| File | Packets | Contains |
|---|---|---|
| normal.pcap | 9 472 | 300 s of benign traffic with traps (below) |
| arp_spoof.pcap | 3 880 | 90 s background + ARP spoof (2 lies: router and victim) |
| port_scan.pcap | 5 857 | 90 s background + SYN scan of 1000 ports |
| syn_flood.pcap | 6 868 | 90 s background + 1500-SYN flood |
| brute_force.pcap | 4 502 | 90 s background + SSH and HTTP brute force |
| mixed.pcap | 15 135 | 300 s background + all four attacks at different times |

**Traps in normal traffic** (things a badly tuned rule would wrongly flag): web browsing
with several parallel connections, DNS, NTP and ping; a busy moment of 150 completed
connections in 4 s; an admin touching 5 server ports; servers replying to many client
ports; 2 normal SSH logins; 3 mistyped web passwords; ARP refreshes, gratuitous ARP
announcements and ARP probes from `0.0.0.0`; a refused connection (RST) and an
unanswered SYN that is retried.

**`data/ground_truth.json`** lists, for every PCAP, each attack entry with attack name,
layer, attacker IP and MAC, target, start/end time (Unix and ISO format) and a description.
The entries are produced by the same code that creates the attack packets, so the answer
key cannot drift away from the files. `mixed.pcap` has 6 entries: 2 for ARP (router + victim),
1 scan, 1 flood, 2 brute force (SSH + HTTP).

---

## 5. Results (real runs)

`python -m layerguard --pcap <file>` with the default `config/rules.yaml`:

| File | Alerts | Details |
|---|---|---|
| normal.pcap | **0** | no false alarms |
| arp_spoof.pcap | 2 | `de:ad:be:ef:00:66` impersonating 192.168.1.1 and 192.168.1.20 (15 repeats each grouped) |
| port_scan.pcap | 1 | 192.168.1.70 → 192.168.1.10, peak 1000 ports in 5.0 s, high |
| syn_flood.pcap | 1 | 192.168.1.80 → 192.168.1.10:80, peak 1456 half-open, high |
| brute_force.pcap | 2 | 192.168.1.90 SSH (30 attempts, high); 192.168.1.91 web (25 failed logins, medium) |
| mixed.pcap | 6 | exactly one alert per ground-truth entry, all 4 attack types, correct attackers |

Every alert was raised *during* the attack's ground-truth time range (the tests check this).

Speed on this laptop (WSL): reading and decoding `mixed.pcap` with Scapy ran at about
10 500 packets/s; the detectors alone handled about 135 000 packets/s. So Scapy's
decoding is the bottleneck, not the rules.

---

## 6. The tests

`pytest -v` runs 37 tests (all passed, about 21 s). They generate fresh PCAPs into a
temporary folder first, so they never depend on old files.

- **test_detection.py**: normal.pcap → no alerts; each attack PCAP → an alert with the right
  attack, attacker, target and time **and no wrong alerts**; mixed.pcap → all 4 attacks; alerts
  have all required fields and the right layer; anti-spam (1500 SYNs → 1 alert).
- **test_detectors_unit.py**: hand-made packet sequences for edge cases: exactly 15 ports = no
  alert but 16 = alert; server replies ignored; slow scans outside the window ignored; completed
  handshakes are not a flood; spoofed floods name no attacker; successful web logins not counted;
  ARP probes ignored; the real owner isn't blamed; trusted bindings.
- **test_config.py**: changing a threshold in the config really changes detection; disabling a
  detector works; a missing setting gives a clear error.
- **test_tracker.py**: windows forget old events and idle keys.
- **test_packet_reader.py**: field extraction and HTTP parsing.
- **test_storage_and_cli.py**: the command line saves correct rows to SQLite, `--reset-db` works,
  a missing file gives a clear error, and the live-capture code path works (by replaying a PCAP
  through the same `sniff()` callback, because live capture needs sudo).

---

## 7. Known limitations (what a cleverer attacker could do)

Being honest about these is part of the Information Security course. A rule-based IDS
only catches what its rules describe.

**All detectors**
- **Going slow beats every threshold.** A scan of 1 port every 15 s (nmap `-T1`), a brute force
  of 5 guesses per minute, and so on, never cross a threshold inside the window.
- **Spreading out** across many attacker IPs (a "distributed" attack) keeps each IP under
  the limit, because most counters are per source.
- **IPv6 is ignored.** Only IPv4 and ARP are analysed. An attacker using IPv6 is invisible.
- **Encryption hides L7.** HTTPS (port 443) logins can't be read, so web brute force over HTTPS
  is not detected.
- **The IDS only sees what reaches it.** On a switched network a normal PC only sees its own
  traffic plus broadcasts. In WSL, `eth0` is a virtual network inside Windows, so a live
  capture mostly shows your own laptop's traffic.
- **Memory under attack.** Windows limit memory over time, but an attacker sending packets from
  millions of fake IPs could still create many entries within one window.

**ARP spoofing**
- "First MAC seen is genuine" can be wrong: if the attacker speaks before the real device,
  the real device gets blamed. Use `trusted_bindings` for important IPs like the router.
- Legitimate MAC changes cause false alarms: replacing a network card, a laptop switching
  between Wi-Fi and cable with the same IP, DHCP giving an old IP to a new device, or
  router fail-over setups that share an IP.

**Port scan**
- UDP scans are not counted (only TCP), and nor are "horizontal" scans (one port on many hosts).

**SYN flood**
- A flood spread across many ports (each under 100) or many targets is missed.
- With spoofed source IPs we detect the flood but can't name the attacker.
- Other floods (UDP flood, ACK flood, ICMP flood) are out of scope.

**Brute force**
- SSH counts connections, not guesses. SSH allows several password tries per connection
  (OpenSSH's `MaxAuthTries` is 6 by default), so an attacker could make ~6× more guesses
  before being noticed.
- Web apps that answer a wrong password with `200 OK` and an error *page* (instead of 401/403)
  are not counted. Add their status codes, or a different rule, in a later phase if needed.
- Login paths must be listed in the config.

**Alerts**
- An attack that lasts longer than `repeat_suppress_seconds` (60 s) produces one new alert per
  minute. This is deliberate, as a reminder that the attack is still going on.
- In live mode, the final repeat counts and peak values are written to the database when you
  press Ctrl+C. If the program is killed abruptly, the alerts are saved but with their first
  values.

---

## 8. How later phases plug in

- **Dashboard**: read `data/alerts.db` (table `alerts`, one row per alert, with `run_id` and
  `input_source` columns to filter by run). `layerguard.storage.load_alerts()` already returns
  rows as Python dicts. For real-time updates, a dashboard can also be an extra *sink* given to
  `Engine(config, sinks=[...])`.
- **Suricata comparison**: run Suricata on the same `data/pcaps/*.pcap` files and compare its
  alerts with `data/ground_truth.json`, exactly as `tests/helpers.py::matches()` does for LayerGuard.
- **Tuning**: change numbers in `config/rules.yaml` only; no code changes are needed.

---

## Where the numbers come from

- Packet counts: output of `python -m pcapgen`.
- Alerts, peaks and repeats: `python -m layerguard --pcap ...` and the test suite.
- "Normal peak" values and the naive-rule comparisons (40 ports, 150 SYNs): a measurement
  script run over `normal.pcap` during development (it computed the maximum value of each
  rule's counter inside its window).
- Speed: timing of reading and analysing `mixed.pcap` on the development laptop (WSL).
