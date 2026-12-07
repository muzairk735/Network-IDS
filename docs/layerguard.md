# LayerGuard as an Intrusion Detection System

This document explains what LayerGuard is, how it works, how well it worked in our tests
and where its limits are. How to install and run it is in the main [README](../README.md);
the comparison with Suricata is in [comparison.md](comparison.md).

---

## 1. What kind of IDS it is

An **Intrusion Detection System (IDS)** watches network traffic and raises an **alert** when
it sees signs of an attack. LayerGuard is:

| Property | LayerGuard | What the term means |
|---|---|---|
| **Network-based** | yes | it watches packets on the network, not files or logs on one computer |
| **Passive** | yes | it only warns; it never blocks or changes traffic (blocking would make it an *IPS*, an Intrusion *Prevention* System) |
| **Rule-based** | yes | a person writes the rules; nothing is learned from data (no machine learning, no statistics) |
| **Behaviour-based** | mostly | 11 of its 12 rules look at *behaviour* (how much, how many, how fast), not at exact attack bytes |
| **Signature-based** | one rule | the web-attack rule looks for known attack text (SQL injection, cross-site scripting) |
| **Layer-aware** | yes | every rule belongs to the network layer the attack abuses, and every alert says which layer |

## 2. The 12 attacks, grouped by layer

The layers follow the TCP/IP model taught in Computer Networks. LayerGuard covers four of
them, with three attacks each.

| Layer | What happens at this layer | Attacks | Alert when … (default settings) |
|---|---|---|---|
| **Data Link** | devices on the same local network find and talk to each other using hardware (MAC) addresses; a switch forwards their frames | ARP spoofing | one IP address is claimed by a second device |
| | | MAC flooding | more than 50 different devices appear within 10 s |
| | | ARP scan | one device asks "who has this address?" for more than 20 addresses within 10 s |
| **Network** | packets travel between networks using IP addresses; ping (ICMP) checks if a host is alive | Ping sweep | one computer pings more than 10 others within 10 s |
| | | ICMP flood | one computer receives more than 50 pings within 5 s |
| | | Smurf attack | more than 2 pings to a "whole network" (broadcast) address come from one forged sender within 10 s |
| **Transport** | programs talk through numbered ports; TCP opens each connection with a 3-step handshake | Port scan | one computer tries more than 15 different ports of another within 10 s |
| | | SYN flood | a service receives more than 100 unfinished handshakes within 5 s (from one sender or from many, a *distributed* flood) |
| | | Stealth scan | more than 5 strangely-marked packets (NULL, FIN, Xmas) arrive within 10 s |
| **Application** | the services people use: logins, websites, name look-ups (DNS) | Brute-force login | more than 10 login attempts (SSH) or failed website logins within 60 s |
| | | DNS tunneling | more than 5 very long or random-looking names, or more than 100 look-ups, within 60 s |
| | | Web attack | a web request contains a known attack phrase (SQL injection or cross-site scripting) |

Every number above lives in one settings file, `config/rules.yaml`, and can be changed
without touching the code.

## 3. How it works

```mermaid
flowchart LR
    A[PCAP file] --> R[Packet reader]
    B[Replay] --> R
    C[Live capture] --> R
    R --> D["12 detectors<br/>Data Link · Network · Transport · Application"]
    Y[rules.yaml<br/>limits and time windows] --> D
    D --> G[Repeat grouping]
    G --> T[Terminal]
    G --> S[(SQLite database)]
    S --> W[Dashboard<br/>read-only]
```

1. **Packet input.** Packets come from a recording (a *PCAP* file), from a recording played at
   its original speed (*replay*), or straight from a network card (*live*). See
   [modes.md](modes.md).
2. **Packet reader.** Each packet is decoded once, from the Ethernet frame up to HTTP and DNS,
   into one simple record (addresses, ports, flags, DNS name, first line of a web request).
3. **Detectors.** The record is handed to all 12 detectors. Each one keeps a short memory: a
   **sliding time window**, i.e. "what did I see in the last N seconds?". For example, the
   port-scan detector remembers *which different ports* each source touched in the last 10 s.
   Counting *different* things (ports, hosts, devices) instead of just packets is what keeps
   normal busy traffic from looking like an attack.
4. **Alert.** When a count goes over its limit, the detector creates an alert with: time,
   attack, layer, severity (low / medium / high, depending on how far the limit was passed),
   attacker, target and a one-sentence explanation in plain English.
5. **Repeat grouping.** An attack keeps breaking the rule for as long as it lasts. To avoid
   thousands of identical alerts, repeats within 60 s are counted on the first alert instead.
6. **Outputs.** Alerts are printed in the terminal and saved in an SQLite database. The web
   dashboard only *reads* that database; it never detects anything itself.

**Who is the attacker?** Normally the source IP address. Two cases are special: for local
network attacks seen by hardware address (ARP spoofing, ARP scan, Smurf) the attacker is the
device's MAC address, which the attacker did not fake. For MAC flooding and a distributed SYN
flood, every sender address is fake, so LayerGuard honestly reports the attacker as
"unknown".

## 4. How well it worked (measured)

All numbers come from our own test runs on recordings (method: [testing.md](testing.md)).

| Test | Result |
|---|---|
| 12 attacks, one recording each (13 cases: the SYN flood once from one sender and once from 60) | **13 of 13 detected**, each with the right attacker |
| All 12 attacks inside 7 minutes of normal traffic (`mixed.pcap`) | **16 alerts, exactly one per attack step**, all 12 types |
| 5 minutes of normal traffic full of "traps" (busy browsing, typos in passwords, …) | **0 false alarms** |
| 9 evasion tricks (an attacker trying to hide) | 2 detected, 1 partly, 6 missed |
| 3 real scans made with the nmap tool (public recordings) | 3 of 3 detected |
| Real public recordings without attacks | 22 false alarms, all from one real internet-provider router (see 5.6) |
| Start-up time and memory | 0.15 s, 52 MB |
| Speed on a large file (262,700 packets) | about 5,700 packets per second (46.4 s) |

## 5. Limitations (what an attacker or a real network could do)

| # | Limitation | Seen in our tests | Possible fix |
|---|---|---|---|
| 5.1 | **Packets are judged one by one.** An attack cut into small IP fragments or small TCP pieces is never seen as a whole. | fragmented port scan, web attack in fragments and in tiny TCP pieces: missed | put fragments and TCP pieces back together before checking |
| 5.2 | **Fixed time windows.** An attacker who goes slowly stays under every "more than N in W seconds" limit. | slow port scan (one port every 12 s) and slow DNS tunnel: missed | add a second, much longer window to each rule |
| 5.3 | **Web text is decoded only once.** Text that is encoded twice slips past. | double-encoded web attack: missed | decode until nothing changes |
| 5.4 | **"First device seen owns the address."** If ARP spoofing is already running when LayerGuard starts, it blames the real router. | partly detected, wrong device blamed | write the router's real MAC address into the settings file (already supported) |
| 5.5 | **Services found by port number only.** A website on an unusual port, or any encrypted (HTTPS) traffic, is not inspected. | — | recognise web traffic by its content; HTTPS cannot be read by any IDS without decryption |
| 5.6 | **Normal-but-noisy devices look like attackers.** A real internet-provider router asked for about 170 addresses in 10 s, exactly like an ARP scan. | 22 false alarms | an allow-list of known routers |
| 5.7 | **Single-port probes are invisible.** Probing one port is not a "scan" by definition. | nmap one-port probes: missed (by Suricata too) | accepted by design |
| 5.8 | **Speed.** Python reads each packet into objects on a single processor core. | ~5,700 packets/s | fine for a classroom network; too slow for a busy company link |
| 5.9 | **Home advantage.** The 12 attacks are the ones LayerGuard was built for, and the test recordings were made by the same team. | — | the scores show it does its job, not that it is a better IDS than a professional one |

## 6. Security and privacy of LayerGuard itself

* It reads untrusted packets, and live capture needs administrator rights (sudo). The code is
  small but has never had a security review.
* It stores only alerts (addresses, counts, a sentence), never full packets, which keeps
  personal data to a minimum. The alert database is never uploaded to the public repository.
* All attack traffic in this project is either synthetic (made by our own code with private,
  invented addresses) or sent only to the same computer (the loopback addresses 127.x.x.x).
