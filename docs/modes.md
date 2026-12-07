# LayerGuard's modes: what each one simulates and how

LayerGuard always runs the same 12 detectors. What changes between modes is **where the
packets come from**. All modes save their alerts to the same database (`data/alerts.db`),
and the dashboard always shows the newest run.

| Mode | Command | Packets come from | Speed | Needs sudo | Same result every time |
|---|---|---|---|---|---|
| **PCAP** | `python -m layerguard --pcap FILE` | a recording | as fast as possible | no | yes |
| **Replay** | `python -m layerguard --replay FILE --speed 4` | a recording | the recording's own pace (optionally faster) | no | yes |
| **Live** | `sudo .venv/bin/python -m layerguard --live INTERFACE` | a network interface, right now | real time | yes | no (real traffic varies) |
| **Replay demo** | `./demo.sh` | `mixed.pcap`, replayed at 4× | ~105 s | no | yes |
| **Live demo** | `sudo .venv/bin/python -m livedemo` | real attack packets sent to this computer | ~2 min | yes | nearly |

A **PCAP file** is a recording of network packets with the exact time each one arrived.
An **interface** is a network connection of the computer, e.g. `eth0` (the network card) or
`lo` (*loopback*, the computer talking to itself).

---

## 1. The recordings: a simulated network

`python -m pcapgen` builds 15 recordings with code; nothing is sent anywhere. A packet is just
bytes with a sender and receiver written inside, so "20 computers" simply means 20 different
invented addresses written into the packets.

* **Simulated network:** a small office LAN (192.168.1.x) with a router, a server and normal
  clients, plus pretend internet servers (10.10.0.x). Normal devices use fake hardware
  addresses starting `02:00:…`, attackers `de:ad:…`. Only private addresses are used.
* **Normal traffic** includes deliberate traps that a careless rule would flag: busy web
  browsing, a burst of 150 completed connections, a few mistyped passwords, ARP refreshes.
* **One recording per attack** (attack + background traffic), one with 5 minutes of normal
  traffic only, and `mixed.pcap`: 7 minutes of normal traffic with all 12 attacks one after
  the other, bottom layer first.
* **Answer key:** `data/ground_truth.json` lists who attacked whom and when in every
  recording. It is written by the same code that makes the attack packets, so it cannot
  drift away from them.
* The generator uses fixed random seeds, so everyone gets identical files.

## 2. PCAP mode: analyse a recording

```bash
python -m layerguard --pcap data/pcaps/mixed.pcap
```
Reads the file as fast as possible (7 minutes of traffic in about 5 seconds). The detectors
use the time stamps stored in the file, not the clock, so the result is identical every
time. Used for tests, experiments and quick analysis.

## 3. Replay mode: a recording played "as if it were happening now"

```bash
python -m layerguard --replay data/pcaps/mixed.pcap --speed 4
```
Simulates watching a live network, but with a known, repeatable attack sequence.

* Before each packet LayerGuard **waits** until it is that packet's turn: with `--speed 4`, a
  7-minute recording plays in about 105 seconds, so attacks appear on the dashboard one by one.
* Every time stamp is moved to "now" by the same amount, so the gaps between packets stay
  exactly the same. The rules therefore see exactly what they see in PCAP mode and raise the
  same alerts (checked by a test).
* At speeds above 1×, alert times follow the recording's clock, which runs faster than the
  real clock.

`./demo.sh` is the one-command version: it empties the database, starts the dashboard, and
replays `mixed.pcap` at 4× (16 alerts, all 12 attacks).

## 4. Live mode: real packets from a network interface

```bash
sudo .venv/bin/python -m layerguard --live lo      # loopback: this computer only
sudo .venv/bin/python -m layerguard --live eth0    # the network card
```
LayerGuard asks the operating system for a copy of every packet on that interface (this
needs administrator rights, hence `sudo`). It listens on **one interface per run**; stop it
with Ctrl+C, and it prints a summary.

On `lo`, Linux shows every packet twice (once going out, once coming in); LayerGuard skips the
outgoing copy so nothing is counted double. On other interfaces both directions are kept.

## 5. Live demo: real attacks against this computer only

```bash
sudo .venv/bin/python -m livedemo            # run it
.venv/bin/python -m livedemo --dry-run       # rehearsal without sudo, sends no raw packets
```
Run it while `--live lo` and the dashboard are running. It performs 9 short attacks (8 of
the 12 types; the SYN flood twice), explains each one first and says which alert to expect.

**How it simulates many computers on one laptop.** Linux treats *every* address from
127.0.0.0 to 127.255.255.255 as "this computer". A ping to 127.0.0.2 … 127.0.0.30 reaches the
same laptop, but LayerGuard sees 30 different hosts. The distributed SYN flood writes 40
invented sender addresses (127.1.0.x) into hand-made packets.

**Helper "victims"** run on 127.0.0.1 during the demo: a small website whose login page
always says "wrong password", a DNS receiver that swallows the tunnel's look-ups, and a
deliberately overloaded server for the SYN floods (an overloaded server silently ignores new
handshakes, so they really stay unfinished).

**Not in the live demo:** ARP spoofing, MAC flooding, ARP scan and Smurf. They need a real
local network with other devices and broadcast addresses, which loopback does not have. They
are shown in the replay demo.

**Safety:** every single packet is checked; anything not addressed inside 127.x.x.x is refused.
The system's own DNS forwarders (127.0.0.53 and 127.0.0.54) are refused too, because they pass
questions on to the internet.

---

## 6. Watching a real network, or an attack from a second computer

> ⚠️ Only attack computers you own, on a network you control, with permission. Never point
> attack tools at other people's devices or networks. The interface `eth0` can carry real,
> other people's traffic: capture there only when you are allowed to.

*This setup is not part of our tested results; the steps below follow from how LayerGuard
and networks work, and you should check each one on your own machines.*

### 6.1 What LayerGuard can see

| Where LayerGuard runs | What it sees |
|---|---|
| on the victim computer | everything sent **to and from that computer**, plus broadcasts (e.g. ARP "who has …?") |
| on a computer plugged into a switch's **mirror port** (SPAN) or a network **TAP** | the traffic of the whole network |
| on a normal switch port or Wi-Fi | only its own traffic and broadcasts: a switch delivers other people's traffic only to them |

So the simplest experiment is: **computer B attacks computer A, and LayerGuard runs on A.**

### 6.2 Step by step

1. **Network.** Put A and B on the same private network you control (a home router, a phone
   hotspot, or a cable between them). Note A's address, e.g. `192.168.1.10`.
2. **Pick the interface on A.** List the interfaces and their addresses:
   ```bash
   ip -br addr
   ```
   Use the one that holds A's address (often `eth0`). Any interface name works with `--live`;
   nothing has to be added to the code.
3. **Tell LayerGuard about the network** in `config/rules.yaml`:
   * `smurf.local_networks`: your network, e.g. `192.168.1.0/24` (needed to recognise its
     broadcast address);
   * optional `arp_spoof.trusted_bindings`: your router's IP and its real MAC address, so a
     spoofer can never be mistaken for the router.
4. **Start the dashboard and LayerGuard on A** (two terminals):
   ```bash
   streamlit run dashboard/app.py
   ```
   ```bash
   sudo .venv/bin/python -m layerguard --live eth0 --reset-db
   ```
5. **Attack from B** (examples, run on B against A only):

   | Attack | Example on B | Note |
   |---|---|---|
   | Port scan | `nmap -sT -p 1-1000 192.168.1.10` | |
   | Stealth scan | `sudo nmap -sN -p 1-100 192.168.1.10` (also `-sF`, `-sX`) | also raises a port scan |
   | Ping sweep / ARP scan | `sudo nmap -sn 192.168.1.0/24` | on a local network nmap asks with ARP, so A sees the ARP requests; it touches every device, so only on your own lab network |
   | ICMP flood | `sudo ping -f -c 1000 192.168.1.10` | |
   | Brute-force login | many `ssh wronguser@192.168.1.10` attempts | A must run an SSH server |
   | Web attack | `curl "http://192.168.1.10:8080/?id=1%27%20or%201=1"` | A must run a web server on port 80 or 8080, e.g. `python3 -m http.server 8080` |

6. Alerts appear in A's terminal and on the dashboard within a few seconds.

### 6.3 WSL-specific notes (this laptop)

* WSL here uses **mirrored networking**: WSL's interfaces mirror Windows' network adapters,
  and `eth0` may carry real traffic. Whether packets from another computer reach WSL's
  `eth0`, and whether Windows' firewall lets connections through to a server inside WSL, has
  **not been tested** in this project.
* If it does not work, the most reliable option is to run LayerGuard on a real Linux
  computer, or in a Linux virtual machine whose network adapter is in **bridged** mode, so it
  sits directly on the network.
* Data Link attacks (ARP spoofing, MAC flooding) can only be tried on a real local network,
  ideally an isolated lab switch, because they disturb every device on that network.
