# LayerGuard: project rules for Claude

## What this project is
LayerGuard is a simple, **rule-based Network Intrusion Detection System (IDS)** built by a
team of 5 university students (3rd semester, BS Computer Science) for two courses:
Computer Networks and Information Security. **Deadline: 1 December 2026.** Keep things simple
and working rather than ambitious.

An IDS watches network packets and raises **alerts** when it sees signs of an attack.
It does **not** block anything; it only alerts.

"Layer-aware" means every detector is organised by the network layer the attack abuses,
and every alert says which layer it belongs to.

## The 4 attacks LayerGuard detects (exactly these)
1. **ARP spoofing** (Data Link layer, L2): a device lies about which MAC address owns an IP
   (e.g. pretends to be the router).
2. **Port scan** (Network/Transport layer, L3/L4): one source tries many different ports on a
   target in a short time.
3. **SYN flood** (Transport layer, L4): a flood of TCP SYN packets whose handshakes are never completed.
4. **Brute-force login** (Application layer, L7): many repeated login attempts to the same
   service in a short time (e.g. SSH port 22, or an HTTP login page returning failures).

Status: Phase 1 (detector, synthetic PCAPs, tests) and Phase 2 (Streamlit dashboard, replay
mode, one-command demo, loopback live demo docs) are done. Later phases: comparison with
Suricata, written report. Alerts live in SQLite; detectors are modular; outputs are "sinks".

**One alert database:** `data/alerts.db` inside the project (`layerguard/paths.py: DB_PATH`).
Every mode (pcap, replay, live), `./demo.sh` and the dashboard use it; relative `--db` paths
are resolved from the project folder, and a sudo run hands the file back to the real user
(SUDO_UID). Live capture on `lo` skips Linux's duplicate "outgoing" copy of each packet.

## The user
The user is a beginner. Explain everything in plain, simple English and define technical terms
the first time they are used.

## HARD RULES (every phase)
- **Rule-based detection ONLY.** No machine learning, no scikit-learn, no statistics-based
  anomaly detection.
- Rules are **threshold rules over time windows** (e.g. "more than 15 different ports from one
  source to one target within 10 seconds"). **All thresholds and windows live in
  `config/rules.yaml`**, never hard-coded.
- **Language: Python 3.** Scapy (packets), PyYAML (config), SQLite via built-in `sqlite3`
  (alerts), pytest (tests), Streamlit (dashboard, added in Phase 2 at the user's request; it
  brings pandas and Altair). Avoid other libraries unless truly needed; if one is added, tell
  the user and explain why.
- **The dashboard only reads** the SQLite database (read-only, via `dashboard/queries.py`).
  Never put detection logic in the dashboard.
- **Simple, readable code** that students can explain in a viva. Clear comments, small files,
  clear names. No clever tricks.
- **NEVER invent results.** Every number, "it works" claim, or test outcome must come from
  something actually run. If something fails, say so plainly.
- **Safety:** attacks exist ONLY as synthetic (code-generated) PCAP files or inside this local
  WSL environment. Never send attack traffic to any real or external machine.
- **Public repo:** never write passwords, API keys, tokens or personal data into any file.
  Keep `.gitignore` covering the venv, `__pycache__`, the alerts database, large generated files.
- **Environment:** WSL (Ubuntu) on Windows. Live capture needs sudo. **Never run sudo yourself**;
  tell the user the exact command to run.
- **Git:** commit after each major task with a clear message. **Do NOT push**; the user pushes.
- If a test fails, fix the real cause (tune the rule or the generator honestly) and explain the
  change. Never weaken a test just to make it pass.

## Environment facts (checked in Phase 2)
- WSL uses **mirrored networking**: `localhost` is shared with Windows, so the dashboard
  (bound to localhost:8501) opens at http://localhost:8501 in the Windows browser.
  WSL cannot connect to Windows's own localhost services. `eth0` may carry real network
  traffic: use `lo` for live demos.
- Python 3.14 in `.venv`. No Node.js, nmap or sqlite3 CLI installed. The dashboard shows times
  in WSL's local time zone.
- Dashboard screenshots: headless Windows Chrome driven from Windows Python (stdlib only),
  with a throwaway profile in the Windows temp folder.

## Quick commands
```bash
source .venv/bin/activate
python -m pcapgen                           # (re)create synthetic PCAPs + ground truth
python -m layerguard --pcap data/pcaps/mixed.pcap
python -m layerguard --replay data/pcaps/mixed.pcap --speed 3
./demo.sh                                   # dashboard + replay, http://localhost:8501
streamlit run dashboard/app.py -- --db data/alerts.db
sudo .venv/bin/python -m layerguard --live lo                            # user runs this, not Claude
./stop_demo.sh                              # stop leftover dashboards/replays/live runs, free port 8501
pytest -v
```
