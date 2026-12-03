# LayerGuard: a layer-aware, rule-based Network IDS

LayerGuard is a small **Intrusion Detection System (IDS)**: a program that watches network
packets and raises an **alert** when it sees signs of an attack. It only alerts. It never
blocks traffic.

It detects **12 attacks, 3 per network layer**, and every alert says which layer the
attack abuses:

| Layer | Attack | What it looks like |
|---|---|---|
| **L2 Data Link** | ARP spoofing | one IP address suddenly claimed by a second MAC address |
| | MAC flooding | a huge number of new, different source MAC addresses in seconds |
| | ARP scan | one device asking ARP "who has this IP?" for many addresses |
| **L3 Network** | Ping sweep | one source pinging many different hosts |
| | ICMP flood | far too many pings to one target |
| | Smurf attack | pings to a broadcast address with the victim's address forged as sender |
| **L4 Transport** | Port scan | one source probing many ports on one target |
| | SYN flood | many TCP handshakes started but never finished (also *distributed* over many senders) |
| | Stealth scan | TCP packets with flag combinations normal traffic never uses (NULL, FIN, Xmas) |
| **L7 Application** | Brute-force login | many (failed) logins to SSH or a web login page |
| | DNS tunneling | DNS look-ups with very long, random-looking names, or far too many of them |
| | Web attack | web requests containing SQL injection or XSS patterns (content matching) |

Detection is **rule-based**: simple threshold rules over time windows, plus one list of text
patterns, all editable in [`config/rules.yaml`](config/rules.yaml). No machine learning.

![LayerGuard dashboard](docs/screenshots/01_dashboard_overview.png)

Plain-English explanations: [Phase 1 (the detector)](docs/explanations/phase1.md) ·
[Phase 2 (dashboard, replay, demo)](docs/explanations/phase2.md) ·
[Phase 2.5 (12 attacks, database fix, live demo)](docs/explanations/phase2_5.md) ·
[Comparison with Suricata: findings](docs/research/findings.md) ·
[All measured results](results/summary.md)

---

## Quick start (3 steps)

```bash
cd Network-IDS
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # once (see below)
./demo.sh
```
Then open **http://localhost:8501** in your **Windows** browser (Chrome/Edge) and watch
the alerts appear. Press **Ctrl+C** in the terminal to stop.
Closed the terminal without Ctrl+C? Run `./stop_demo.sh`.

---

## 1. Install (Ubuntu / WSL)

You need Python 3.10 or newer (this project was built with Python 3.14). Keep the project
**inside WSL** (e.g. `~/Network-IDS`), not under `/mnt/c/...`: it's faster and avoids
permission problems.

```bash
# 1. Go into the project folder
cd ~/Network-IDS

# 2. Create a "virtual environment": a private folder for this project's libraries
python3 -m venv .venv

# 3. Turn it on (do this every time you open a new terminal)
source .venv/bin/activate

# 4. Install the libraries (about 100 MB because of the dashboard; can take a while)
pip install -r requirements.txt

# 5. Create the synthetic test recordings (PCAP files, ~30 s)
python -m pcapgen
```
Step 5 writes 15 recordings to `data/pcaps/`: `normal.pcap`, one file per attack
(`arp_spoof`, `mac_flood`, `arp_scan`, `ping_sweep`, `icmp_flood`, `smurf`, `port_scan`,
`syn_flood`, `syn_flood_distributed`, `stealth_scan`, `brute_force`, `dns_tunnel`,
`web_attack`) and `mixed.pcap` (all 12 attacks in 7 minutes of normal traffic), plus the
answer key `data/ground_truth.json`. The PCAPs are not stored in git; the generator always
produces byte-identical files. (`./demo.sh` runs this step automatically if they are missing.)

Optional, only for trying your own scans in the live demo: `sudo apt install -y nmap`.
The scripted live demo itself needs nothing extra (it uses Scapy and Python only).

All commands below assume you are in the project folder with the virtual environment on
(`source .venv/bin/activate`).

## 2. Replay demo (one command, shows all 12 attacks)

```bash
./demo.sh
```
This clears old alerts, starts the dashboard, and replays `mixed.pcap` (7 minutes of
traffic containing all 12 attacks, one after the other, bottom layer first) at 4× speed,
so it takes about 105 seconds. The terminal tells you when to open
**http://localhost:8501**. The replay starts after 15 seconds, or immediately if you press
**Enter**. Alerts appear in the terminal and on the dashboard: 16 alerts in total, because
some attacks have two parts (e.g. ARP spoofing lies to both the victim and the router, and a
stealth scan is also a port scan). When the replay ends, the dashboard keeps running until
you press **Ctrl+C**.

```bash
./demo.sh --speed 7      # faster replay (60 s)
./demo.sh --speed 1      # original speed (7 minutes)
./demo.sh --port 8502    # use another port if 8501 is busy
./demo.sh --help
./stop_demo.sh           # stop anything a demo left running (frees port 8501)
```

## 3. Live demo (real packets on loopback, needs sudo)

Here LayerGuard captures **real** packets while a script attacks **this computer only**
(the loopback range 127.0.0.0/8: "127.0.0.1 = me"). Nothing leaves your laptop. You need
three terminals, all in `~/Network-IDS`:

```bash
# Terminal 1: the dashboard (reads data/alerts.db, the ONE alert database)
source .venv/bin/activate
streamlit run dashboard/app.py
#   -> open http://localhost:8501 in the Windows browser

# Terminal 2: LayerGuard listening on loopback (sudo asks for your Linux password)
sudo .venv/bin/python -m layerguard --live lo --reset-db
#   -> it prints "Saving alerts to: /home/.../Network-IDS/data/alerts.db"

# Terminal 3: the attacker script (about 2 minutes)
sudo .venv/bin/python -m livedemo
```
The script runs 9 attacks **one at a time** (8 of the 12 types; the SYN flood is shown twice). Before each one it prints what the attack is,
its layer, what it will do, and which alert to expect; then it waits 8 seconds (press
**Enter** to go on at once). Each attack lasts only a few seconds:

| # | Live attack | Expected alert (terminal 2 and dashboard) |
|---|---|---|
| 1 | Ping sweep of 127.0.0.1 … 127.0.0.30 | `PING_SWEEP` (L3), target 127.0.0.0/24 |
| 2 | ICMP flood: 500 pings in 5 s | `ICMP_FLOOD` (L3), target 127.0.0.1 |
| 3 | Port scan of ports 1–200 | `PORT_SCAN` (L4) |
| 4 | SYN flood: 600 SYNs in 5 s to a helper on port 9000 | `SYN_FLOOD` (L4), source 127.0.0.1 |
| 5 | Distributed SYN flood from 40 forged senders 127.1.0.x | `SYN_FLOOD` (L4), rule `syn_flood.distributed`, source "unknown (spoofed?)" |
| 6 | NULL, FIN and Xmas scans | `STEALTH_SCAN` (L4) "NULL, FIN, Xmas scan" |
| 7 | 15 wrong passwords to a helper login page on port 8080 | `BRUTE_FORCE` (L7), target 127.0.0.1:8080 |
| 8 | 120 DNS queries with long random names | `DNS_TUNNEL` (L7) |
| 9 | 5 web requests with SQL injection / XSS | `WEB_ATTACK` (L7), listing the patterns |

**ARP spoofing, MAC flooding, ARP scan and Smurf are skipped** (the script says why): they
need a real local network with other devices, Ethernet/ARP and broadcast addresses, which
loopback doesn't have. They are in the replay demo.

On the dashboard keep **Analysis run = Latest run** (it shows `live:lo`); new alerts appear
within ~3 seconds. At the end press **Ctrl+C** in terminal 2: LayerGuard prints a summary
and saves the final numbers. Stop the dashboard with Ctrl+C in terminal 1.

Rehearse without sudo (explains everything, checks every packet, sends no raw packets):
`.venv/bin/python -m livedemo --dry-run --pause 0`

**Safety:** the script refuses any address outside 127.0.0.0/8 (checked for every single
packet), and also refuses 127.0.0.53/127.0.0.54, the system's DNS resolvers, because they
forward questions to the internet. Its helper servers listen on 127.0.0.1 only and are
stopped at the end (or by `./stop_demo.sh`). **Never point attack tools at machines you
don't own.**

Want to try your own scan? With nmap installed: `nmap -sT -p 1-1000 127.0.0.1` in
terminal 3 also raises a port scan alert.

## 4. Run the dashboard on its own

```bash
streamlit run dashboard/app.py                     # reads data/alerts.db (every mode writes there)
streamlit run dashboard/app.py -- --db other.db    # another database (experiments only)
```
Open **http://localhost:8501** in your Windows browser. The dashboard refreshes itself every
3 seconds, so you can leave it open while you analyse, replay or capture in another
terminal. Stop it with **Ctrl+C**.

## 5. Analyse a PCAP

```bash
python -m layerguard --pcap data/pcaps/mixed.pcap                 # as fast as possible
python -m layerguard --replay data/pcaps/mixed.pcap --speed 4     # "real time" (for demos)
```
Alerts are printed in the terminal and saved to the SQLite database `data/alerts.db`.
That is the **one** alert database: every mode, the demo and the dashboard use it, no matter
which folder you start from or whether you use sudo.

Useful options:
```bash
python -m layerguard --pcap data/pcaps/normal.pcap --reset-db   # empty the database first
python -m layerguard --pcap data/pcaps/mixed.pcap --db my.db    # another database (experiments only;
                                                                 # the dashboard reads data/alerts.db)
python -m layerguard --pcap data/pcaps/mixed.pcap --config config/rules.yaml
python -m layerguard --help
```

Look at saved alerts without the dashboard:
```bash
python -c "from layerguard.storage import load_alerts; [print(r['time_iso'], r['attack'], r['severity'], r['explanation']) for r in load_alerts('data/alerts.db')]"
```

## 6. Run the tests

```bash
pytest -v
```
(139 tests, about 70 seconds. They generate their own fresh PCAPs in a temporary folder.)

## 7. Compare with Suricata

We ran LayerGuard and the IDS **Suricata** 8.0.3 on the same recordings. You don't need to repeat
this to read the results: they are in [`results/summary.md`](results/summary.md) (tables),
`results/charts/` (charts) and [`docs/research/findings.md`](docs/research/findings.md) (what
they mean). To repeat it, Suricata must be installed (`sudo apt install suricata suricata-update`):

```bash
python -m pcapgen && python -m pcapgen.evasion && python experiments/make_large_pcap.py
suricata-update -D experiments/suricata/data -o experiments/suricata/data/rules --no-reload
cat experiments/suricata/data/rules/suricata.rules experiments/suricata/layerguard_equivalent.rules \
    > experiments/suricata/data/rules/default_plus_layerguard_equivalent.rules
python experiments/run_tools.py --sets main evasion     # Suricata needs ~15 s per file
python experiments/evaluate.py && python experiments/make_report.py
```
These scripts overwrite the files in `results/` (git can bring them back: `git restore results`);
recordings you did not run are left out or shown as "not run".
The complete list of commands (repeated timing runs, public captures) is in
[`docs/research/environment.md`](docs/research/environment.md), and what each script does is in
[`experiments/README.md`](experiments/README.md). A newer ruleset download can change Suricata's results.

---

## Troubleshooting (WSL)

| Problem | Fix |
|---|---|
| `http://localhost:8501` doesn't open in the Windows browser | Check the terminal: the dashboard must be running (look for `Uvicorn server started on localhost:8501`). Make sure you typed `http://`, not `https://`. If WSL was just updated or the laptop resumed from sleep, run `wsl --shutdown` in Windows PowerShell, reopen Ubuntu and try again. |
| `Port 8501 is already in use` | A dashboard from an earlier demo is still running (e.g. you closed its terminal without Ctrl+C). Run `./stop_demo.sh`: it stops every dashboard, replay, demo and live listener and frees port 8501. Or use another port: `./demo.sh --port 8502` (then open `http://localhost:8502`). |
| Live alerts appear in the terminal but **not on the dashboard** | 1) The sidebar's **Alert database** must say `data/alerts.db` (LayerGuard prints the file it saves to when it starts; both must be the same file). 2) **Analysis run** should be *Latest run* (or pick the `live:lo` run). 3) Is it really *your* dashboard? An old one may still hold port 8501 and a new one then silently starts on 8502: run `./stop_demo.sh`, then start the dashboard again. 4) Leave **Auto-refresh** on. |
| `Cannot write to .../alerts.db: the file belongs to another user` | An OLD version of LayerGuard ran with sudo and left a root-owned file. Delete it (the `data/` folder is yours, so no sudo is needed): `rm -f data/alerts.db`, or keep it: `sudo chown $USER:$USER data/alerts.db`. New sudo runs give the file back to you automatically. |
| Live demo: `Could not start a helper server` | An earlier live demo is still running (ports 8080/9000/53). Run `./stop_demo.sh`. |
| Live demo: no `DNS_TUNNEL` alert | Something else already listens on 127.0.0.1:53. Check with `sudo ss -lunp 'sport = :53'`. |
| `python3 -m venv .venv` fails ("ensurepip is not available") | Install the venv module: `sudo apt install python3-venv`, then retry. |
| `pip install` is very slow or times out | The dashboard libraries are ~100 MB. On a slow connection, just wait or retry with `pip install --timeout 120 -r requirements.txt`. |
| `./demo.sh: Permission denied` | Run `chmod +x demo.sh stop_demo.sh` once, or start them with `bash demo.sh`. |
| `/usr/bin/env: 'bash\r': No such file or directory` | The files got Windows line endings (the repo was cloned with Windows Git). Clone it **inside WSL** instead, or fix with `sed -i 's/\r$//' demo.sh stop_demo.sh`. |
| `PCAP file not found` | Create the test recordings: `python -m pcapgen`. |
| Live capture: `Permission denied` / `Operation not permitted` | Live capture needs sudo: `sudo .venv/bin/python -m layerguard --live lo`. |
| `No module named 'scapy'` under sudo | You ran `sudo python ...`, which uses the system Python. Use the venv's Python: `sudo .venv/bin/python ...`. |
| Dashboard shows old alerts, or none | Check the sidebar: the **Alert database** path and the **Analysis run** ("Latest run" shows only the newest run). `./demo.sh` and `--reset-db` empty `data/alerts.db`. |
| A demo terminal was closed without Ctrl+C | Run `./stop_demo.sh` to stop everything that is left over. |
| A capture on `eth0` shows strange or real traffic | On this laptop WSL uses *mirrored* networking, so `eth0` can show real traffic from your network. Use `lo` for demos. |

---

## Project layout

```
layerguard/            the IDS itself
  __main__.py          command line: --pcap / --replay / --live
  config.py            loads and checks config/rules.yaml
  layers.py            the 12 attack names and their 4 network layers
  packet_reader.py     reads PCAP files / live capture into simple records
  tracker.py           sliding time-window counters (the IDS "memory")
  detectors/           one file per attack (12 files, 3 per layer)
  alerts.py            the Alert record + anti-spam (repeat grouping)
  engine.py            sends every packet through every detector; outputs ("sinks")
  storage.py           saves alerts in SQLite (and fixes file ownership under sudo)
  paths.py             the ONE alert database: data/alerts.db inside the project
  output.py            prints alerts nicely in the terminal
  replay.py            replay mode: play a PCAP at its original pace
  demo.py              the one-command replay demo (started by ./demo.sh)
livedemo/              the scripted live attack demo on 127.x (sudo .venv/bin/python -m livedemo)
  safety.py            refuses every address outside 127.0.0.0/8
  servers.py           tiny helper "victims" on 127.0.0.1 (web/login, DNS sink, busy server)
  attacks.py           the 9 limited live attacks
dashboard/
  app.py               the Streamlit web dashboard (only displays, never detects)
  queries.py           read-only database queries used by the dashboard
.streamlit/config.toml dashboard settings (localhost only, no usage statistics)
demo.sh                one-command replay demo
stop_demo.sh           stops every leftover dashboard / replay / live process, frees port 8501
pcapgen/               generator for the synthetic test PCAPs
config/rules.yaml      every threshold, time window and text pattern
data/pcaps/            the generated PCAP files (not in git)
data/ground_truth.json which attacks are in each PCAP (the "answer key")
data/alerts.db         the alert database (not in git)
tests/                 pytest tests (pytest.ini points pytest at them)
experiments/           scripts that compare LayerGuard with Suricata (see experiments/README.md)
results/               what those scripts measured
  summary.md           all result tables (start here); charts/ has the charts
  results.csv          one row per recording, tool and attack: Detected / Partial / Missed
  alerts.csv, performance.csv, evaluation.json    the data behind the tables
  run_log*.txt         console output of the runs (run_log_alerts.txt = the current alert counts)
docs/explanations/     plain-English explanations (phase1.md, phase2.md, phase2_5.md)
docs/research/         research notes on Suricata, findings, test environment, sources
docs/screenshots/      dashboard screenshots
reports/               the written reports (Word files)
```

## Safety
Attack traffic exists **only** as synthetic PCAP files made by `pcapgen`, or as small,
time-limited attacks against your own machine (127.0.0.0/8) in the live demo. Nothing in
this project sends attack packets to any other machine. All addresses in the PCAPs are
private (192.168.x.x / 10.x.x.x / 172.16.x.x) and all MAC addresses are fake (`02:00:...`
and `de:ad:...`). The dashboard listens on `localhost` only, so other devices on your Wi-Fi
can't open it, and Streamlit's usage statistics are switched off.
