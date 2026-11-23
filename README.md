# LayerGuard: a layer-aware, rule-based Network IDS

LayerGuard is a small **Intrusion Detection System (IDS)**: a program that watches network
packets and raises an **alert** when it sees signs of an attack. It only alerts. It never
blocks traffic.

It detects four attacks, and every alert says which **network layer** the attack abuses:

| Attack            | Layer                     | What it looks like                                   |
|-------------------|---------------------------|------------------------------------------------------|
| ARP spoofing      | L2 Data Link              | one IP address suddenly claimed by a second MAC      |
| Port scan         | L3/L4 Network/Transport   | one source probing many ports on one target          |
| SYN flood         | L4 Transport              | many TCP handshakes started but never finished       |
| Brute-force login | L7 Application            | many (failed) logins to SSH or a web login page      |

Detection is **rule-based**: simple threshold rules over time windows, all editable in
[`config/rules.yaml`](config/rules.yaml). No machine learning.

![LayerGuard dashboard](docs/screenshots/01_dashboard_overview.png)

Plain-English explanations: [Phase 1 (the detector)](docs/explanations/phase1.md) ·
[Phase 2 (dashboard, replay, demo)](docs/explanations/phase2.md)

---

## Quick start (3 steps)

```bash
cd Network-IDS
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # once (see below)
./demo.sh
```
Then open **http://localhost:8501** in your **Windows** browser (Chrome/Edge) and watch
the alerts appear. Press **Ctrl+C** in the terminal to stop.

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

# 5. Create the synthetic test recordings (PCAP files, ~15 s)
python -m pcapgen
```
Step 5 writes `normal.pcap`, `arp_spoof.pcap`, `port_scan.pcap`, `syn_flood.pcap`,
`brute_force.pcap`, `mixed.pcap` to `data/pcaps/` and the answer key `data/ground_truth.json`.
The PCAPs are not stored in git; the generator always produces byte-identical files.
(`./demo.sh` also runs this step automatically if the files are missing.)

All commands below assume you are in the project folder with the virtual environment on
(`source .venv/bin/activate`).

## 2. Run the demo (one command)

```bash
./demo.sh
```
This clears old alerts, starts the dashboard, and replays `mixed.pcap` (5 minutes of
traffic containing all 4 attacks) at 3× speed, so it takes about 100 seconds. The terminal
tells you when to open **http://localhost:8501**. The replay starts after 15 seconds,
or immediately if you press **Enter**. Alerts appear in the terminal and on the dashboard.
When the replay ends, the dashboard keeps running until you press **Ctrl+C**.
Closed the terminal without Ctrl+C? Run `./stop_demo.sh` to stop whatever is left over.

```bash
./demo.sh --speed 5      # faster replay (60 s)
./demo.sh --speed 1      # original speed (5 minutes)
./demo.sh --port 8502    # use another port if 8501 is busy
./demo.sh --help
```

## 3. Run the dashboard on its own

```bash
streamlit run dashboard/app.py                     # reads data/alerts.db (every mode writes there)
streamlit run dashboard/app.py -- --db other.db    # another database (experiments only)
```
Open **http://localhost:8501** in your Windows browser. The dashboard refreshes itself every
3 seconds, so you can leave it open while you analyse, replay or capture in another
terminal. Stop it with **Ctrl+C**.

## 4. Analyse a PCAP

```bash
python -m layerguard --pcap data/pcaps/mixed.pcap                 # as fast as possible
python -m layerguard --replay data/pcaps/mixed.pcap --speed 3     # "real time" (for demos)
```
Alerts are printed in the terminal and saved to the SQLite database `data/alerts.db`.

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

## 5. Live capture (optional, needs sudo)

Live capture watches a real network interface and needs administrator rights. For a safe
demo, watch only the **loopback** interface `lo` (the computer talking to itself) and scan
your own machine. You need three terminals, all in the project folder:

```bash
# Terminal 1: the dashboard (it reads data/alerts.db, the ONE alert database)
source .venv/bin/activate
streamlit run dashboard/app.py

# Terminal 2: LayerGuard capturing on loopback (asks for your password).
# It saves to the same data/alerts.db and prints the full path when it starts.
sudo .venv/bin/python -m layerguard --live lo --reset-db

# Terminal 3: scan YOUR OWN machine (127.0.0.1 never leaves this computer)
sudo apt install -y nmap                # once
nmap -sT -p 1-1000 127.0.0.1
# no nmap? this does a similar (smaller) scan with plain bash:
for p in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; done
```
A **port scan** alert from `127.0.0.1` should appear in terminal 2 and, within a few
seconds, on the dashboard (sidebar "Analysis run" = *Latest run*, which shows `live:lo`).
Press Ctrl+C in terminal 2 to stop. Details, expected output and WSL limitations are in
[docs/explanations/phase2.md](docs/explanations/phase2.md#6-optional-live-capture-demo-loopback-only).
**Never scan machines you don't own.**

## 6. Run the tests

```bash
pytest -v
```
(54 tests, about 1 minute. They generate their own fresh PCAPs in a temporary folder.)

---

## Troubleshooting (WSL)

| Problem | Fix |
|---|---|
| `http://localhost:8501` doesn't open in the Windows browser | Check the terminal: the dashboard must be running (look for `Uvicorn server started on localhost:8501`). Make sure you typed `http://`, not `https://`. If WSL was just updated or the laptop resumed from sleep, run `wsl --shutdown` in Windows PowerShell, reopen Ubuntu and try again. |
| `Port 8501 is already in use` | A dashboard from an earlier demo is still running (e.g. you closed its terminal without Ctrl+C). Run `./stop_demo.sh`: it stops every dashboard, replay, demo and live listener and frees port 8501. Or use another port: `./demo.sh --port 8502` (then open `http://localhost:8502`). |
| `python3 -m venv .venv` fails ("ensurepip is not available") | Install the venv module: `sudo apt install python3-venv`, then retry. |
| `pip install` is very slow or times out | The dashboard libraries are ~100 MB. On a slow connection, just wait or retry with `pip install --timeout 120 -r requirements.txt`. |
| `./demo.sh: Permission denied` | Run `chmod +x demo.sh` once, or start it with `bash demo.sh`. |
| `/usr/bin/env: 'bash\r': No such file or directory` | The files got Windows line endings (the repo was cloned with Windows Git). Clone it **inside WSL** instead, or fix with `sed -i 's/\r$//' demo.sh`. |
| `PCAP file not found` | Create the test recordings: `python -m pcapgen`. |
| Live capture: `Permission denied` / `Operation not permitted` | Live capture needs sudo: `sudo .venv/bin/python -m layerguard --live lo ...`. |
| Live capture: `No module named 'scapy'` | You ran `sudo python ...`, which uses the system Python. Use the venv's Python: `sudo .venv/bin/python ...`. |
| `Cannot write to .../alerts.db: the file belongs to another user` | An OLD version of LayerGuard ran with sudo and left a root-owned file. Delete it (the `data/` folder is yours, so no sudo needed): `rm -f data/alerts.db`, or keep it: `sudo chown $USER:$USER data/alerts.db`. New sudo runs give the file back to you automatically. |
| Live alerts appear in the terminal but **not on the dashboard** | 1) The sidebar's **Alert database** must say `data/alerts.db` (LayerGuard prints the file it saves to when it starts; both must match). 2) **Analysis run** should be *Latest run* (or pick the `live:lo` run). 3) Is it really *your* dashboard? An old one may still hold port 8501 and a new one then silently starts on 8502: run `./stop_demo.sh`, then start the dashboard again. 4) Leave **Auto-refresh** on. |
| Dashboard shows old alerts, or none | Check the sidebar: the **Alert database** path and the **Analysis run** ("Latest run" shows only the newest run). `./demo.sh` empties `data/alerts.db` at the start. |
| A demo terminal was closed without Ctrl+C | Run `./stop_demo.sh` to stop everything that is left over. |
| A capture on `eth0` shows strange or real traffic | On this laptop WSL uses *mirrored* networking, so `eth0` can show real traffic from your network. Use `lo` for demos. |

---

## Project layout

```
layerguard/            the IDS itself
  __main__.py          command line: --pcap / --replay / --live
  config.py            loads config/rules.yaml
  layers.py            the 4 attack names and their network layers
  packet_reader.py     reads PCAP files / live capture into simple records
  tracker.py           sliding time-window counters (the IDS "memory")
  detectors/           one file per attack (arp_spoof, port_scan, syn_flood, brute_force)
  alerts.py            the Alert record + anti-spam (repeat grouping)
  engine.py            sends every packet through every detector; outputs ("sinks")
  storage.py           saves alerts in SQLite
  paths.py             the ONE alert database: data/alerts.db inside the project
  output.py            prints alerts nicely in the terminal
  replay.py            replay mode: play a PCAP at its original pace
  demo.py              the one-command demo (started by ./demo.sh)
dashboard/
  app.py               the Streamlit web dashboard (only displays, never detects)
  queries.py           read-only database queries used by the dashboard
.streamlit/config.toml dashboard settings (localhost only, no usage statistics)
demo.sh                one-command demo
stop_demo.sh           stops every leftover dashboard / replay / live process, frees port 8501
pcapgen/               generator for the synthetic test PCAPs
config/rules.yaml      every threshold and time window
data/pcaps/            the generated PCAP files (not in git)
data/ground_truth.json which attacks are in each PCAP (the "answer key")
tests/                 pytest tests (pytest.ini points pytest at them)
docs/explanations/     plain-English explanations (phase1.md, phase2.md)
docs/screenshots/      dashboard screenshots for the report
```

## Safety
Attack traffic exists **only** as synthetic PCAP files made by `pcapgen`, or as a scan of
your own machine (127.0.0.1) in the optional live demo. Nothing in this project sends attack
packets to any other machine. All addresses in the PCAPs are private (192.168.x.x / 10.x.x.x)
and all MAC addresses are fake (`02:00:...` and `de:ad:be:ef:...`). The dashboard listens on
`localhost` only, so other devices on your Wi-Fi can't open it, and Streamlit's usage
statistics are switched off.
