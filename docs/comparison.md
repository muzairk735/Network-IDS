# LayerGuard vs Suricata: how they work and how they performed

We tested our own IDS, LayerGuard, against **Suricata 8.0.3**, a widely used professional
open-source IDS, on the same recordings. This document compares how the two work and what we
measured. How the tests were done is in [testing.md](testing.md); Suricata in more depth:
[suricata_networks.md](suricata_networks.md) and [suricata_security.md](suricata_security.md).

---

## 1. Three configurations

| Name | What it is |
|---|---|
| **LayerGuard** | our IDS with its default settings |
| **Suricata default** | Suricata with the standard free ruleset (*Emerging Threats Open*, 53,593 rules) and its default settings, exactly as a beginner would install it |
| **Suricata tuned** | the same, plus 27 rules we wrote ourselves to describe our 12 attacks in Suricata's rule language |

## 2. How they work

| | LayerGuard | Suricata |
|---|---|---|
| **Main idea** | 12 behaviour rules: "more than N of something within W seconds" | tens of thousands of *signatures*: descriptions of known attacks, malware and misbehaving protocols |
| **What it is good at** | behaviour: scans, floods, spoofing, guessing passwords | recognising *known* threats precisely |
| **Layers it can write rules for** | Data Link, Network, Transport, Application | Network, Transport, Application (it can *log* Data Link messages but cannot alert on them) |
| **Counting** | counts *different* things (different ports, hosts, devices) | counts how often a rule matched |
| **Putting split packets back together** | no: every packet is judged alone | yes: IP fragments and TCP streams are rebuilt before checking |
| **Recognising a service** | by port number (e.g. web = port 80) | by the content of the traffic |
| **Can block traffic** | no (detection only) | yes, when placed in the traffic path (IPS mode) |
| **Alert text** | one plain-English sentence with the layer | the rule's name; the analyst works out the meaning |
| **Built with** | Python, one processor core | compiled code, many cores, fast pattern matching |
| **Rules come from** | our own code and one settings file | a community ruleset, updated daily |

## 3. Results

### 3.1 Detecting the 12 attacks

| Layer | Attacks | LayerGuard | Suricata default | Suricata tuned |
|---|---|---|---|---|
| Data Link | ARP spoofing, MAC flooding, ARP scan | 3 of 3 | 0 | 0 (cannot be written as Suricata rules) |
| Network | ping sweep, ICMP flood, Smurf | 3 of 3 | 0 | 2 (Smurf: blamed the victim instead of the attacker) |
| Transport | port scan, SYN flood, stealth scan | 3 of 3 | 0 | 3 of 3 |
| Application | brute-force login, DNS tunneling, web attack | 3 of 3 | 0 | 3 of 3 |
| | distributed SYN flood (60 senders) | detected | missed | detected |
| **Total (13 cases)** | | **13** | **0** (1 partly) | **9** (1 partly) |

![Detected attacks per layer](../results/charts/detection_by_layer.png)

Inside the 7-minute mixed recording the picture was the same: LayerGuard 12 of 12 attack
types, Suricata default 0, Suricata tuned 8.

### 3.2 False alarms (alerts on harmless traffic)

| Traffic | LayerGuard | Suricata default | Suricata tuned |
|---|---|---|---|
| 5 minutes of normal traffic | **0** | **0** | 6 |
| the 13 attack recordings (alerts that belong to no attack) | 0 | 12 | 136 |
| public real-world recordings with known content | 22 (one real internet-provider router) | 2 | 2 |
| a real, unlabelled recording (alerts we could not confirm as attacks) | 0 | 107 | 107 |

### 3.3 Evasion: an attacker trying to hide (9 tricks)

| Trick | LayerGuard | Suricata default | Suricata tuned |
|---|---|---|---|
| Slow port scan (one port every 12 s) | missed | missed | partly (blamed normal users) |
| Port scan in small IP fragments | missed | missed | **detected** |
| Web attack in small IP fragments | missed | missed | **detected** |
| Web attack in mixed upper/lower case and encoding | **detected** | missed | **detected** |
| Web attack encoded twice | missed | missed | **detected** |
| Web attack split into tiny TCP pieces | missed | missed | **detected** |
| Very slow DNS tunnel | missed | missed | missed |
| SYN flood from 400 different senders | **detected** | partly | **detected** |
| ARP spoofing already running when the IDS starts | partly (blamed the router) | missed | missed |
| **Total** | **2** (1 partly) | **0** (1 partly) | **6** (1 partly) |

![Evasion results](../results/charts/evasion_results.png)

### 3.4 Real nmap scans (public recordings)

Three scans of many ports: LayerGuard 3 of 3, Suricata default 0 (2 partly), Suricata tuned
3 of 3. Three probes of a *single* port: missed by all three configurations.

### 3.5 Speed and memory (median of 5 runs, start-up included)

| | LayerGuard | Suricata default | Suricata tuned |
|---|---|---|---|
| Start-up (a 4-packet file) | 0.15 s, 52 MB | 15.0 s, 580 MB | 15.2 s, 595 MB |
| Large file (262,700 packets) | 46.4 s, 65 MB | 19.5 s, 644 MB | 17.0 s, 668 MB |

Once started, Suricata processed packets **at least about 8 times faster**, but it needs about
15 seconds and ten times more memory before it reads its first packet.

![Processing time](../results/charts/processing_time.png)

## 4. What the results mean

1. **Suricata cannot write rules for the Data Link layer.** It understands ARP and can log
   it, but its rule language starts at the IP layer. ARP spoofing, MAC flooding and ARP
   scanning are therefore invisible to its alerts. LayerGuard was designed layer by layer and
   catches all three.
2. **"Installed" does not mean "protected".** Default Suricata caught none of our 12 attacks,
   for two reasons:
   * its settings treat every private address (192.168.x.x, 10.x.x.x) as "our own network", and
     about a fifth of its rules only look at attackers *outside* that network. Our attackers
     were inside;
   * its free ruleset describes known tools and malware, not general behaviour such as "many
     ports" or "too many pings".

   When we told it that any address can be an attacker, it caught the web attack, the
   password guessing over SSH and the real nmap scans, but still none of the floods, sweeps
   or the DNS tunnel.
3. **Counting different things keeps behaviour rules quiet.** Suricata can only count how often
   a rule matched, so our Suricata port-scan rule had to count connection attempts. A normal
   user opening many connections to one website then looked like a scan: 6 false alarms on
   normal traffic, against 0 for LayerGuard, which counts *different* ports.
4. **Suricata handles packets better.** It rebuilds fragmented packets and TCP streams and
   decodes text more thoroughly. That is why it beat four hiding tricks that beat LayerGuard.
5. **Both can be beaten by going slowly.** Every rule of the form "more than N within W
   seconds" misses an attacker who stays under N.
6. **Explaining vs. covering.** LayerGuard explains each alert in a sentence and names the
   layer; Suricata covers tens of thousands of known threats that LayerGuard knows nothing
   about.

**Conclusion:** they do different jobs. Suricata is a fast, general engine for known threats,
mainly where traffic enters a network. LayerGuard is a small, explainable tool for attack
*behaviour* inside a local network, including the Data Link layer. In our tests neither
replaced the other.

## 5. Other well-known IDS tools

| | Suricata | Snort 3 | Zeek | LayerGuard |
|---|---|---|---|---|
| Main approach | signatures | signatures + built-in modules | detailed logs + scripts | 12 behaviour rules |
| Data Link (ARP) | logs only | ARP-spoofing module | ARP events for scripts | 3 rules |
| Scan detection | counting rules | port-scan module | scripts | counts different ports and hosts |
| Can block | yes | yes | no | no |

Snort 3 and Zeek can cover the Data Link gap; we read their documentation but did not test
them.

## 6. How fair is this comparison?

* **Home advantage.** We wrote both LayerGuard and the attack recordings, and the 12 attacks are
  exactly what LayerGuard was built for. Its perfect score shows it does its job, not that it
  is a better IDS than Suricata.
* **Our Suricata rules are student rules.** An expert could write better ones.
* **Simplified traffic.** Our synthetic "encrypted" traffic is random bytes, which Suricata
  correctly reported as broken; those alerts counted against it.
* **One laptop, recordings only.** Timings vary from run to run (a repeat a week later was
  faster for all tools, with the same ranking), and live capture at full network speed was not
  measured.
* **One ruleset version.** The free ruleset changes daily; a newer download can change
  Suricata's results.
