# Phase 2.5: from 4 attacks to 12, the database fix, and a live demo

This document explains, in plain English, what changed in Phase 2.5 and why.

1. [The "live alerts don't appear on the dashboard" bug](#1-the-live-alerts-dont-appear-on-the-dashboard-bug)
2. [The 12 attacks at a glance](#2-the-12-attacks-at-a-glance)
3. [The eight new attacks, one by one](#3-the-eight-new-attacks-one-by-one)
4. [Two bugs the new recordings uncovered](#4-two-bugs-the-new-recordings-uncovered)
5. [How "many hosts" are simulated](#5-how-many-hosts-are-simulated)
6. [PCAP, replay and live mode: what is the difference?](#6-pcap-replay-and-live-mode-what-is-the-difference)
7. [The live demo: how it works and what was (not) verified](#7-the-live-demo-how-it-works-and-what-was-not-verified)
8. [Limitations: how an attacker could slip past each new rule](#8-limitations-how-an-attacker-could-slip-past-each-new-rule)
9. [Tests](#9-tests)

---

## 1. The "live alerts don't appear on the dashboard" bug

**What happened.** During the 3-terminal live demo, LayerGuard printed a port scan alert,
but the dashboard never showed it.

**What we found** (by looking at the files, not by guessing):

- The alert **was** saved correctly, in the file `data/live_alerts.db`, owned by `root`
  (because it was created by a `sudo` run). Its single row was
  `live:lo  port_scan  count=81`.
- The dashboard's reading code *could* read that root-owned file fine (we tested it).
- The other file, `data/alerts.db`, held only that morning's replay (6 alerts).

So LayerGuard and the dashboard were most likely looking at **two different files**.
The Phase 2 instructions used `--db data/live_alerts.db` for the live demo; the dashboard
reads `data/alerts.db` unless it is started with `-- --db data/live_alerts.db`, and so does
`./demo.sh`. One forgotten `-- --db ...`, or an old dashboard still running on port 8501
(a new one then silently moves to 8502), is enough to show the wrong file. We can't see
exactly which command was typed, but the evidence fits this explanation.

Two weaker problems made this setup fragile:

- **Relative paths.** `data/alerts.db` was looked up from the *current folder*. Start
  LayerGuard from another folder and it would write somewhere else.
- **Root-owned files.** A file created under `sudo` belongs to root. The dashboard could
  still read it, but your normal user could no longer change it (`./demo.sh` couldn't
  clear it, for example).

**The fix.**

| Problem | Fix |
|---|---|
| Two database files | There is now **one** database, `data/alerts.db` inside the project (`layerguard/paths.py`). PCAP, replay and live mode, `./demo.sh` and the dashboard all use it. The docs no longer mention a second file. |
| Relative paths | Relative paths are always taken from the **project folder**, wherever you start from. LayerGuard prints the full path it saves to when it starts, so you can compare it with the dashboard's sidebar. |
| Root-owned file | When LayerGuard runs under sudo, `sudo` tells it who you really are (the `SUDO_UID` and `SUDO_GID` environment variables). Right after creating or opening the database, LayerGuard gives the file back to you with `chown`, plus the folder if it had to create it (but never an existing folder such as `/tmp`). The temporary `alerts.db-journal` helper file that SQLite makes while writing is deleted after every save, so nothing root-owned stays behind. If an old root-owned file is found by a normal run, LayerGuard stops with the exact fix command. |
| Saving immediately | New alerts were already saved (committed) the moment they were raised; that's unchanged. New: live mode now listens in 1-second slices and saves pending updates (growing counts) after each slice, even when no packets arrive. Before, these were only saved when the next packet came along. |
| Leftover processes | `./stop_demo.sh` stops every leftover dashboard, replay, demo, live listener and live attack script, and checks that port 8501 is free. It sends Ctrl+C first (so LayerGuard saves its final numbers), and asks for sudo only if something started with sudo is still running. |

**A related live-capture fix.** On the loopback interface `lo`, Linux hands every packet to
capture programs **twice** ("outgoing" and "incoming"). tcpdump hides the outgoing copy;
Scapy's default capture socket does not. Rules that *count* packets (ICMP flood, DNS query
rate, web attack) would then have counted double. On `lo`, LayerGuard now uses Scapy's
`L2Socket`, which skips the outgoing copies. (We confirmed this by reading Scapy's source
code; it still needs to be confirmed in a real sudo capture: see section 7.)

**Old file:** `data/live_alerts.db` (owned by root) is no longer used and was deleted. Because the `data/`
folder belongs to you, such a file can be deleted without sudo: `rm -f data/live_alerts.db`.

---

## 2. The 12 attacks at a glance

| Layer | Attack | Rule (all numbers in `config/rules.yaml`) | Attacker named by |
|---|---|---|---|
| L2 Data Link | ARP spoofing | one IP claimed by more than 1 MAC within 300 s | MAC |
| | **MAC flooding** | more than 50 different source MACs within 10 s | nobody (all fake) |
| | **ARP scan** | one device asks for more than 20 different IPs within 10 s | MAC + IP |
| L3 Network | **Ping sweep** | one source pings more than 10 different hosts within 10 s | IP |
| | **ICMP flood** | more than 50 pings to one target within 5 s | IP (if one source sent at least half) |
| | **Smurf** | more than 2 pings to a broadcast address, same forged sender, within 10 s | MAC (the IP is forged) |
| L4 Transport | Port scan | more than 15 different ports, one source to one target, within 10 s | IP |
| | SYN flood (+ **distributed**) | more than 100 half-open handshakes to one IP:port within 5 s; *distributed* if at least 10 senders and none sent half | IP, or nobody if distributed |
| | **Stealth scan** | more than 5 NULL / FIN-only / Xmas packets to one target within 10 s | IP |
| L7 Application | Brute-force login | more than 10 SSH connections or failed web logins within 60 s | IP |
| | **DNS tunneling** | more than 5 suspicious names, or more than 100 queries, per source within 60 s | IP |
| | **Web attack** | any HTTP request containing a known SQL injection / XSS pattern | IP |

(**bold** = new in Phase 2.5.) The port scan moved from "L3/L4 Network/Transport" to
"L4 Transport", so that every layer has exactly three attacks; ports are a transport-layer idea.

**Avoiding alert spam** works as before: identical alerts (same attack, same attacker, same
target) within 60 s are grouped into one alert with a "Repeats" counter, and the alert keeps
the peak value (e.g. "2007 different MACs").

---

## 3. The eight new attacks, one by one

For each attack: what it is, which layer, what it looks like in the traffic, the rule that
catches it, and why we chose those numbers. Every number below is in `config/rules.yaml`.

### 3.1 MAC flooding (L2 Data Link)

**What it is.** A network *switch* keeps a table of which device (MAC address) sits behind
each of its ports, learned from the *source* MAC of every frame. The table is small. A tool
like `macof` sends thousands of frames per second, each with a new invented source MAC.
When the table is full, many switches fall back to sending every frame out of every port,
like an old "hub", and the attacker can eavesdrop on everyone.

**In the traffic.** A sudden explosion of never-seen-before source MACs (and random IP
addresses inside). Our recording: 2,000 frames in 10 s, each with a random `de:ad:…` MAC.

**Rule.** More than **50** different source MACs within **10 s**. A home or office LAN has a
few dozen devices; our normal recording has about 12. Fifty leaves room for a busy office
while staying far below the thousands a flood produces.

**Attacker?** Unknown: every frame carries a fake MAC. The dashboard shows
"unknown (spoofed?)". (Finding the real attacker would need the switch's port number, which
an IDS listening on the network can't see.)

### 3.2 ARP scan (L2 Data Link)

**What it is.** ARP asks "who has 192.168.1.57? tell me". Every device answers for its own
address, even if its firewall blocks everything else. Asking for *every* address of the
network lists all devices that are switched on (tools: `arp-scan`, `netdiscover`).

**In the traffic.** One MAC broadcasting ARP requests for 192.168.1.1, .2, .3, … .254 within
a few seconds. Only existing devices reply.

**Rule.** One device asks for more than **20** different IPs within **10 s**. Normal devices
ask for the few machines they talk to; in our normal traffic a laptop that "rebooted" asks
for 6 neighbours, and the router asks back about 6 devices. A device announcing its own
address ("gratuitous ARP") is not counted.

### 3.3 Ping sweep (L3 Network)

**What it is.** "Ping" (an ICMP *echo request*) asks "are you there?"; the target answers
with an *echo reply*. Pinging every address of a network one after another shows which
computers are alive: reconnaissance before an attack (`nmap -sn`, `fping -g`).

**In the traffic.** One source sending echo requests to many *different* destinations in a
short time. Our recording sweeps 10.10.0.1–254 (the pretend internet behind the router) at
50 per second; the few servers that exist reply.

**Rule.** One source pings more than **10** different hosts within **10 s**. A person
troubleshooting pings one or two machines; our normal traffic includes a user pinging a
website 4 times and an admin pinging 3 machines. Only echo *requests* count: a server
answering many clients sends replies, not requests.

### 3.4 ICMP flood (L3 Network)

**What it is.** Sending pings as fast as possible at one victim (`ping -f`). The victim must
answer each one, wasting bandwidth and processing time.

**In the traffic.** A wall of echo requests to one address. Our recording: 1,000 in 5 s.

**Rule.** More than **50** pings to one target within **5 s** (more than 10 per second).
The normal `ping` command sends 1 per second. Like the SYN flood, we count per *target* and
name an attacker only if one source sent at least half (flooders may forge their address).

### 3.5 Smurf attack (L3 Network)

**What it is.** A *broadcast address* means "everyone on this network" (for 192.168.1.0/24
it is 192.168.1.255). The attacker sends pings to the broadcast address with the
**victim's** IP written as the sender. Every host then replies to the victim at once: one
small ping becomes dozens of replies (an *amplification* attack). Modern systems ignore
broadcast pings, so Smurf is rare today, but the attempt is still worth an alert.

**In the traffic.** Echo requests to `192.168.1.255`; the sender IP is the victim's, but the
Ethernet frame still carries the attacker's *real* MAC.

**Rule.** More than **2** pings to a broadcast address, with the same claimed sender,
within **10 s**. Broadcast addresses are 255.255.255.255 plus the last address of each
network listed in `local_networks` (for the recordings: 192.168.1.0/24). Normal computers
practically never ping a broadcast address, so the threshold can be very low.

**Attacker?** Named by MAC; the target is the victim.

### 3.6 Distributed SYN flood (L4 Transport, extension of the SYN flood)

**What it is.** The same SYN flood as before (handshakes started and never finished), but
sent from many machines at once (a botnet), or with many forged sender addresses. Each
sender alone sends only a little.

**Did the old rule catch it?** Honestly: yes, in part. The Phase 1 rule already counted
half-open connections per *target* (all senders together), so a distributed flood did raise
an alert, just without saying it was distributed.

**What changed.** The rule now looks at the senders after the threshold is crossed:

- one sender sent at least half of the half-open connections → *single-source* flood,
  attacker named;
- at least **10** different senders (`distributed_min_sources`) and none sent half →
  rule `syn_flood.distributed`: "a DISTRIBUTED flood from 60 different source IPs, none
  sending more than 25". No attacker can be named.

Our recording: 1,500 SYNs in 5 s from 60 forged senders in 10.20.x.x, 25 each. A test also
checks 30 senders × 5 SYNs: each alone is harmless, together they flood.

### 3.7 Stealth scan (L4 Transport)

**What it is.** Every TCP packet has *flags*, little on/off switches: SYN (start), ACK
(acknowledge), FIN (finish), RST (reset), PSH (push), URG (urgent). Normal TCP uses only a
few combinations. Scanners use impossible ones, because closed ports answer them with RST
while open ports stay silent, and simple filters that only watch SYNs miss them:

- **NULL scan:** no flags at all;
- **FIN scan:** FIN alone. A real "goodbye" happens inside an existing connection, and
  *every* packet of an existing connection carries ACK. So a FIN without ACK can't belong to
  any connection. That's how we know "there is no existing connection" without having to
  track connections;
- **Xmas scan:** FIN + PSH + URG ("lit up like a Christmas tree").

**Rule.** One source sends more than **5** such packets to one target within **10 s**. The
alert names the types seen, e.g. "(NULL, FIN, Xmas scan)". Normal traffic never sends these,
so the threshold is small; we don't alert on a single packet because one odd packet can be a
glitch. Normal connection closes use FIN+ACK and are ignored.

**Also a port scan.** These probes have no ACK flag, so the port scan rule counts them too.
A stealth scan of more than 15 ports raises *both* alerts. That is correct: it is a port
scan, done sneakily. The recordings' answer key lists both.

### 3.8 DNS tunneling (L7 Application)

**What it is.** DNS turns names into addresses. Almost every network lets DNS through, so
attackers hide data *inside the names* they look up, e.g.
`nbswy3dpeb3w64tmmqqgczdpfzxw2ylu.ojsxg5dsnfxgo3tbnvswy.t.tunnel.example.test`, and their DNS
server answers with more hidden data (tools: iodine, dnscat2). Used to smuggle data out of a
company or to control malware.

**In the traffic.** Many DNS queries from one computer, with very long names made of random
letters and digits, all under one domain. Our recording: 150 queries in 60 s, ~85 characters
of random base32 each.

**Rule.** A name is *suspicious* if:
- the whole name is longer than **100** characters, or
- one *label* (the part between two dots) is longer than **40** characters (DNS allows 63;
  normal labels are words), or
- a label of at least **30** characters has a randomness score above **4.3**.

Alert if one source sends more than **5** suspicious names, or more than **100** queries of any
kind, within **60 s**.

**The randomness score** is *Shannon entropy*: a fixed formula (add up −p·log₂(p) over the
characters, where p is how often each character appears). Text with few, repeated characters
scores low; evenly mixed random text scores high. It is not machine learning: nothing is
learned, the formula and the threshold are fixed. But we measured it, and **it is a weak
signal on its own**:

| Label | Length | Entropy |
|---|---|---|
| `my-load-balancer-1234567890` (normal cloud name) | 27 | **4.33** |
| `a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6` (normal cloud name) | 32 | 3.91 |
| random base32, like iodine | 50 | 4.26 – 4.54 |
| random hex (40 chars), like some tunnels | 40 | about 3.75 |

A normal cloud name scored *higher* than some tunnel labels, and hex tunnels scored lower than
a normal name. That is why length and query count do most of the work, and entropy is only
used on long labels (30+ characters) as a helper.

**Why "more than 5".** Some legitimate software also makes long DNS names (e.g. antivirus
"reputation" look-ups that encode a file fingerprint). Our normal recording includes 3 such
look-ups, which *are* suspicious by length, but only 3. A tunnel needs hundreds.

### 3.9 Web attack (L7 Application): content matching

**What it is.**
- **SQL injection:** typing database commands into a web form or address, e.g.
  `/products?id=1' OR 1=1--`, so the site's query
  `SELECT * FROM products WHERE id='1' OR 1=1--'` returns *every* row (`--` starts a comment
  that hides the rest), or `UNION SELECT username, password FROM users` reads another table.
- **XSS (cross-site scripting):** slipping JavaScript into a page, e.g.
  `<script>alert(document.cookie)</script>`, `<img src=x onerror=…>` or a `javascript:` link,
  which then runs in other visitors' browsers.

**Different from all other rules.** The other 11 rules *count* things. This one *reads the
content* of the request and looks for known text, like an antivirus looking for known virus
"signatures".

**Rule.** An HTTP request to port 80 or 8080 whose text contains one of the patterns in
`config/rules.yaml`. Before comparing, the request is *normalised*: URL-decoded (browsers
send `'` as `%27` and spaces as `+`), lower-cased, and runs of spaces squeezed into one. The
alert lists every pattern it found, e.g.
`"' or 1=1" (sql injection), 'union select' (sql injection), '<script' (xss)`.

**Why these patterns.** They are specific *combinations*, not single words: `union select`
(with the space), `' or 1=1`, `'--` (quote right before a comment). A bare `--` or `select`
would fire on normal text. Our normal recording contains web searches like "union station
opening hours", "select-models", "javascript-tutorial", "don't or won't", "O'Brien's 1=1
bread -- easy" and a contact form saying "please select a time … -- I'm free": no alerts.

---

## 4. Two bugs the new recordings uncovered

The first run of the new recordings gave 2 alerts too many. We fixed the real causes:

1. **A false Smurf alert during the ping sweep.** Two mistakes:
   - *the generator:* for addresses with no device, it sent the ping to the "everyone" MAC
     `ff:ff:ff:ff:ff:ff`. A real computer can't do that: it first asks ARP, and if nobody
     answers, no ping is sent at all. (On a LAN, a sweep is really an ARP scan; ICMP sweeps
     happen across a router.) The ping sweep now sweeps the routed network 10.10.0.0/24;
   - *the Smurf rule:* it also counted pings sent to the broadcast **MAC**. That was wrong:
     other hosts only reply if the **IP** address is a broadcast address. The rule now only
     looks at the IP.
2. **The router was accused of ARP spoofing in the 7-minute `mixed.pcap`.** This was an
   old Phase 1 bug, invisible before because the old recording was only 5 minutes, exactly
   the 300-second window. The detector treated "the first MAC *still inside the window*" as
   the genuine owner. Once the router's oldest claim aged out, the attacker's claim was the
   oldest one left, and the router was flagged for claiming its own IP. Fix: the detector now
   remembers each IP's first owner separately (and forgets it only when the IP goes quiet).
   A regression test (`test_genuine_owner_is_not_accused_after_its_old_claims_age_out`)
   keeps it fixed.

No threshold was changed and no test was weakened to make these pass.

---

## 5. How "many hosts" are simulated

**In the recordings.** A packet is just bytes with a sender and a receiver address written
inside. `pcapgen` builds packets with Scapy and writes them into PCAP files; nothing is
sent anywhere. To simulate 20 computers we simply write 20 different (fake) addresses into
the packets: private IPs only (192.168.1.x for the LAN, 10.10.0.x for pretend internet
servers, 10.20.x.x for the forged senders of the distributed flood, 172.16.x.x inside the MAC
flood frames) and clearly fake MACs (`02:00:00:…` for normal devices, `de:ad:…` for attackers).
Each attacker has its own address (e.g. the ping sweeper is 192.168.1.71). The answer key
`data/ground_truth.json` records, for every attack, who did it, to whom and when, and how an
IDS can recognise the attacker (`attacker_seen_as`: by IP, by MAC, or not at all).

**On loopback (live demo).** Linux treats *every* address from 127.0.0.0 to 127.255.255.255
as "this computer". So a ping to 127.0.0.2 or 127.0.0.30 reaches this same laptop, but
LayerGuard sees 30 different hosts: that's how the live ping sweep works. For the distributed
SYN flood, the script writes 40 different forged sender addresses (127.1.0.1 … 127.1.0.40)
into hand-made packets. Writing your own sender address requires a *raw socket*, which is
why the script needs sudo.

---

## 6. PCAP, replay and live mode: what is the difference?

| | PCAP mode `--pcap` | Replay mode `--replay` | Live mode `--live lo` |
|---|---|---|---|
| Packets come from | a recording file | a recording file | the network card, right now |
| Speed | as fast as possible (7 min of traffic in ~4 s) | the recording's own pace, optionally sped up (`--speed 4`) | real time |
| Needs sudo | no | no | yes (capturing packets) |
| Same result every time | yes | yes (the same alerts as PCAP mode) | no (real traffic varies) |
| Used for | tests, quick analysis | the main demo (alerts appear one by one) | showing it works on real packets |
| Database | `data/alerts.db` | `data/alerts.db` | `data/alerts.db` |

Replay shifts every timestamp to "now" by the same whole number of seconds, so the dashboard
shows current times while the rules see exactly the same gaps between packets as in PCAP mode.

---

## 7. The live demo: how it works and what was (not) verified

`sudo .venv/bin/python -m livedemo` performs 9 attacks one at a time against 127.x only.
Before each one it explains the attack, its layer and the expected alert, then waits 8 s (Enter
skips). Every attack is limited by packet count and time (at most 600 packets and 12 seconds
each, about 2 minutes in total).

**Safety.** `livedemo/safety.py` checks the source *and* destination of every single packet:
anything outside 127.0.0.0/8 is refused. It also refuses 127.0.0.53 and 127.0.0.54: on this
WSL machine those are the system's DNS resolvers, which *forward* queries to real DNS
servers on the internet. Sending the fake DNS tunnel there would have let it leave the laptop.
The demo instead starts its own tiny "DNS sink" on 127.0.0.1:53 that swallows the queries.

**Helper "victims"** (all on 127.0.0.1, stopped at the end and by `./stop_demo.sh`):
- a web server on port 8080 whose login page always answers "401 Unauthorized" (for brute
  force) and which receives the web attack requests;
- the DNS sink on port 53;
- a "busy server" on port 9000 for the SYN floods. Why it's needed: on loopback, the forged
  senders are *also* this computer, so normally the kernel would answer each SYN with
  SYN/ACK, receive it itself, and reset it with RST, and the handshake would no longer be
  half-open. But when a server's waiting queue is full, Linux silently **drops** new SYNs (no
  answer at all), exactly like an overwhelmed server. The busy server listens with the
  smallest possible queue and fills it with one connection it never accepts. We tested this
  trick without sudo (new connections time out instead of being refused).

**Skipped attacks** (replay demo only): ARP spoofing, MAC flooding and ARP scan need a real
Ethernet/Wi-Fi network with other devices (loopback has no ARP and every MAC is
00:00:00:00:00:00); Smurf needs a broadcast address and other hosts that reply.

**What was verified without sudo:**
- the safety check refuses non-loopback addresses and the forwarding resolvers (tests);
- the exact packets each raw attack sends were wrapped the way Linux delivers loopback
  traffic and run through LayerGuard: each gives the expected alert, with the expected
  attacker and target (`tests/test_livedemo.py`);
- the helper servers work (login → 401, DNS sink receives, busy server drops SYNs);
- a full `--dry-run` rehearsal ran all 9 attacks in 28 s (the connect scan, brute force and web
  attack really ran against the helper servers; raw packets were checked and counted, 1,790,
  but not sent), and the helper ports were closed afterwards.

**What still needs a real sudo run** (please do it and compare):
- real packet capture on `lo`, and the claim that each packet is counted once. Check: the
  ICMP flood alert should say about **500** pings (not ~1,000);
- the kernel's real behaviour during the SYN floods (the alert should say 100+ half-open
  connections to 127.0.0.1:9000);
- the alerts appearing on the dashboard within a few seconds.

---

## 8. Limitations: how an attacker could slip past each new rule

Every threshold rule has the same basic weakness: **stay just under the threshold** (go
slower, or spread out over time) and you are invisible. More specifically:

| Attack | How to evade the rule | Other limitations |
|---|---|---|
| MAC flooding | Flood more slowly (under 50 new MACs per 10 s); many switches still fill up eventually. | Can't name the attacker (needs the switch port). A big network with more than 50 devices becoming active at once (e.g. after a power cut) could cause a false alarm: raise the threshold. |
| ARP scan | Ask for only 20 addresses per 10 s; scan slowly over minutes. | Assumes a /24 network for the "target" text. |
| Ping sweep | Ping slowly, in random order, or use other probes (TCP, ARP) instead of ICMP. | Monitoring systems that ping many machines will trigger it: they need to be whitelisted (not implemented). |
| ICMP flood | Use many sources (the alert then names nobody) or a different flood type (UDP). | Counts only echo requests. |
| Smurf | Target a network not listed in `local_networks` (the rule only knows the configured broadcast addresses). | Must be configured for each real network. Doesn't use the second clue (a host receiving replies from many hosts it never pinged). |
| Distributed SYN flood | Keep the total under 100 half-open per 5 s per port; spread over many ports. | Can't name the attackers. |
| Stealth scan | Use other odd combinations (e.g. FIN+URG, SYN+FIN), or send at most 5 probes per 10 s. | Only the three classic types are recognised. |
| DNS tunneling | Use short labels (under 40 characters) and names under 100 characters, send fewer than 100 queries per minute, use non-random encodings; or use DNS-over-HTTPS, which is encrypted. | Only DNS on UDP port 53 is examined (not TCP or DoH). Entropy is a weak signal (section 3.8). |
| Web attack | Encode differently (double URL-encoding, HTML entities, `/**/` instead of spaces, `1 = 1` with spaces), use patterns not on the list, split the request across several TCP packets, or simply use **HTTPS**, which LayerGuard can't read. | Only ports 80 and 8080, and only the first 4 KB of each packet. A pattern list can never be complete; it also can't tell whether the attack *succeeded*. |

These limitations are normal for a simple rule-based IDS (real tools like Suricata have
many of the same ones, with much larger rule sets). They are a good discussion point for
the report's comparison with Suricata.

---

## 9. Tests

`pytest -v` runs **139 tests** (about 70 s). New in Phase 2.5:

- `tests/test_database_location.py`: one database path in every mode and in the dashboard,
  relative paths independent of the current folder, alerts visible to the dashboard before a
  run ends, idle saving in live mode, ownership given back under (simulated) sudo, a clear
  error for a root-owned file, loopback duplicate filtering;
- `tests/test_detectors_new.py`: every new rule at its exact threshold, a harmless
  look-alike for each, what the alert reports, and the ARP spoofing regression;
- `tests/test_detection.py`: every attack recording raises the right alert with the right
  attacker and target and nothing else; `normal.pcap` raises **no** alerts; `mixed.pcap`
  raises all **12** attack types (16 alerts, one per ground-truth entry);
- `tests/test_livedemo.py`: safety checks, helper servers, and the live demo's packets;
- dashboard tests: all 12 tiles, the info panel, the layer filter, a real `mixed.pcap` run.
