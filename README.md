# LayerGuard: a layer-aware, rule-based Network IDS

LayerGuard is a small **Intrusion Detection System (IDS)**: a program that watches network
packets and raises an **alert** when it sees signs of an attack. It only alerts; it never
blocks traffic.

It detects **12 attacks, 3 per network layer**, and every alert names the layer the attack
abuses:

| Layer | Attacks |
|---|---|
| **Data Link** | ARP spoofing · MAC flooding · ARP scan |
| **Network** | Ping sweep · ICMP flood · Smurf attack |
| **Transport** | Port scan · SYN flood (single and distributed) · Stealth scan |
| **Application** | Brute-force login · DNS tunneling · Web attack (SQL injection, XSS) |

Detection is **rule-based**: simple "more than N within W seconds" rules plus one list of
attack phrases, all editable in [`config/rules.yaml`](config/rules.yaml). No machine learning.

![LayerGuard dashboard](docs/screenshots/1_overview.png)

## Documentation

| Document | What it covers |
|---|---|
| [docs/layerguard.md](docs/layerguard.md) | LayerGuard as an IDS: how it works, the 12 rules, measured results, limitations |
| [docs/modes.md](docs/modes.md) | the modes (PCAP, replay, live, demos), what each simulates, and how to watch a real network or attacks from a second computer |
| [docs/comparison.md](docs/comparison.md) | LayerGuard vs Suricata: how they work and how they performed |
| [docs/suricata_networks.md](docs/suricata_networks.md) | Suricata from a Computer Networks perspective |
| [docs/suricata_security.md](docs/suricata_security.md) | Suricata from an Information Security perspective |
| [docs/testing.md](docs/testing.md) | how we tested: test data, scoring, machine, how to repeat it |
| [docs/sources.md](docs/sources.md) | the references cited in the docs |

---

## Quick start

```bash
cd ~/Network-IDS
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # once
./demo.sh
```
Then open **http://localhost:8501** in your **Windows** browser and watch the alerts appear.
Press **Ctrl+C** in the terminal to stop. Closed the terminal without Ctrl+C? Run
`./stop_demo.sh`.

## 1. Install (Ubuntu / WSL)

You need Python 3.10 or newer (built with Python 3.14). Keep the project **inside WSL**
(e.g. `~/Network-IDS`), not under `/mnt/c/...`.

```bash
cd ~/Network-IDS
python3 -m venv .venv              # a private folder for this project's libraries
source .venv/bin/activate          # turn it on (in every new terminal)
pip install -r requirements.txt    # about 100 MB because of the dashboard
python -m pcapgen                  # create the synthetic test recordings (~30 s)
```
The last step writes 15 recordings to `data/pcaps/` (normal traffic, one per attack, and
`mixed.pcap` with all 12 attacks in 7 minutes) plus the answer key `data/ground_truth.json`.
`./demo.sh` runs it automatically if the recordings are missing.

All commands below assume the project folder with the virtual environment on.

## 2. Replay demo (one command, all 12 attacks)

```bash
./demo.sh                # 4x speed, about 105 seconds
./demo.sh --speed 7      # faster (60 s)
./demo.sh --port 8502    # if port 8501 is busy
```
It empties the alert database, starts the dashboard and replays `mixed.pcap`. You will see
16 alerts: some attacks have two parts (e.g. ARP spoofing lies to both the victim and the
router, and a stealth scan is also a port scan).

## 3. Live demo (real packets, this computer only, needs sudo)

Three terminals in `~/Network-IDS`:

```bash
streamlit run dashboard/app.py                                  # terminal 1: dashboard
```
```bash
sudo .venv/bin/python -m layerguard --live lo --reset-db        # terminal 2: LayerGuard
```
```bash
sudo .venv/bin/python -m livedemo                               # terminal 3: attacks (~2 min)
```

The script runs 9 short attacks against 127.x.x.x addresses (all of them "this computer"),
explaining each one first:

| # | Live attack | Expected alert |
|---|---|---|
| 1 | Ping sweep of 127.0.0.1 … 127.0.0.30 | `PING_SWEEP` (Network) |
| 2 | ICMP flood: 500 pings in 5 s | `ICMP_FLOOD` (Network) |
| 3 | Port scan of ports 1–200 | `PORT_SCAN` (Transport) |
| 4 | SYN flood: 600 unfinished handshakes in 5 s | `SYN_FLOOD` (Transport), source 127.0.0.1 |
| 5 | Distributed SYN flood from 40 invented senders | `SYN_FLOOD` (Transport), source unknown |
| 6 | NULL, FIN and Xmas scans | `STEALTH_SCAN` (Transport) |
| 7 | 15 wrong passwords to a helper login page | `BRUTE_FORCE` (Application) |
| 8 | 120 DNS look-ups with long random names | `DNS_TUNNEL` (Application) |
| 9 | 5 web requests with SQL injection / XSS | `WEB_ATTACK` (Application) |

ARP spoofing, MAC flooding, ARP scan and Smurf need a real local network with other devices,
so they are only in the replay demo. Rehearse without sudo:
`.venv/bin/python -m livedemo --dry-run --pause 0`.

**Safety:** the script refuses any address outside 127.0.0.0/8 (checked for every packet) and
the system's DNS forwarders 127.0.0.53/54. **Never point attack tools at machines you don't
own.** To watch a real network or attacks from a second computer you own, see
[docs/modes.md](docs/modes.md), section 6.

## 4. Other ways to run it

```bash
streamlit run dashboard/app.py                                 # dashboard only (refreshes every 3 s)
python -m layerguard --pcap data/pcaps/mixed.pcap              # analyse a recording, as fast as possible
python -m layerguard --replay data/pcaps/mixed.pcap --speed 4  # play a recording at its own pace
python -m layerguard --pcap data/pcaps/normal.pcap --reset-db  # empty the database first
python -m layerguard --help
```
Alerts are printed in the terminal and saved to **`data/alerts.db`**, the one alert database
that every mode and the dashboard use. The dashboard always shows the newest run.

## 5. Tests

```bash
pytest -v
```
(About 70 seconds. The tests create their own fresh recordings in a temporary folder.)

## 6. Repeat the comparison with Suricata

Not needed to read the results (they are in [docs/comparison.md](docs/comparison.md) and
`results/`). The commands are in [docs/testing.md](docs/testing.md), section 6.

---

## Troubleshooting (WSL)

| Problem | Fix |
|---|---|
| `http://localhost:8501` doesn't open in the Windows browser | The dashboard must be running (look for `Uvicorn server started on localhost:8501`). Type `http://`, not `https://`. After a WSL update or sleep, run `wsl --shutdown` in Windows PowerShell and reopen Ubuntu. |
| `Port 8501 is already in use` | An old dashboard is still running. Run `./stop_demo.sh`, or use `./demo.sh --port 8502`. |
| Live alerts appear in the terminal but not on the dashboard | LayerGuard prints the database it saves to when it starts; it must be `data/alerts.db`. An old dashboard may still hold port 8501: run `./stop_demo.sh` and start it again. Keep automatic refresh on (⚙️ Refresh). |
| `Cannot write to .../alerts.db: the file belongs to another user` | An old version ran with sudo. Delete it: `rm -f data/alerts.db`. New sudo runs hand the file back to you automatically. |
| Live demo: `Could not start a helper server` | An earlier live demo is still running. Run `./stop_demo.sh`. |
| Live demo: no `DNS_TUNNEL` alert | Something else listens on 127.0.0.1:53. Check with `sudo ss -lunp 'sport = :53'`. |
| `python3 -m venv .venv` fails ("ensurepip is not available") | `sudo apt install python3-venv`, then retry. |
| `./demo.sh: Permission denied` | `chmod +x demo.sh stop_demo.sh`, or run `bash demo.sh`. |
| `/usr/bin/env: 'bash\r': No such file or directory` | Windows line endings. Clone inside WSL, or `sed -i 's/\r$//' demo.sh stop_demo.sh`. |
| `PCAP file not found` | `python -m pcapgen` |
| `No module named 'scapy'` under sudo | Use the project's Python: `sudo .venv/bin/python ...`, not `sudo python ...`. |
| A capture on `eth0` shows strange traffic | WSL uses mirrored networking, so `eth0` can carry real traffic. Use `lo` for demos. |

---

## Project layout

```
layerguard/            the IDS
  packet_reader.py     reads recordings / live capture into simple records
  detectors/           one file per attack (12 files, 3 per layer)
  tracker.py           sliding time windows (the IDS "memory")
  engine.py            sends every packet through every detector
  alerts.py            the alert record + repeat grouping
  storage.py, paths.py the one SQLite alert database: data/alerts.db
  replay.py, demo.py   replay mode and the one-command demo
livedemo/              the scripted live attacks on 127.x (with safety checks)
dashboard/             the web dashboard (only reads alerts, never detects)
  app.py               page layout (5 tabs)
  charts.py, style.py, attack_guide.py, queries.py
pcapgen/               generator for the synthetic recordings
config/rules.yaml      every limit, time window and attack phrase
experiments/           scripts for the Suricata comparison
results/               measured results and charts
docs/                  the documentation (see the table above) and screenshots
reports/               the two written course reports (Word)
tests/                 pytest tests
```

## Safety

Attack traffic exists **only** as synthetic recordings made by `pcapgen`, or as small,
time-limited attacks against your own machine (127.0.0.0/8) in the live demo. All addresses in
the recordings are private and all MAC addresses are fake. The dashboard listens on
`localhost` only, and Streamlit's usage statistics are switched off.
