# LayerGuard: project rules for Claude

## What this project is
LayerGuard is a simple, **rule-based Network Intrusion Detection System (IDS)** built by a
team of 5 university students (3rd semester, BS Computer Science) for two courses:
Computer Networks and Information Security. **Deadline: 6 December 2026.** Keep things simple
and working rather than ambitious.

An IDS watches network packets and raises **alerts** when it sees signs of an attack.
It does **not** block anything; it only alerts.

"Layer-aware" means every detector is organised by the network layer the attack abuses,
and every alert says which layer it belongs to.

## The 12 attacks LayerGuard detects (exactly these: 3 per layer)
Layer names (layerguard/layers.py): "Data Link", "Network", "Transport", "Application".
Never use the short labels L2/L3/L4/L7 anywhere (code, docs, dashboard, reports).

| Layer | Attack (config section) | Rule in one line |
|---|---|---|
| Data Link | ARP spoofing (`arp_spoof`) | one IP claimed by >1 MAC in 300 s (first-seen MAC = owner) |
| Data Link | MAC flooding (`mac_flood`) | >50 different source MACs in 10 s (attacker unknown) |
| Data Link | ARP scan (`arp_scan`) | one MAC asks ARP for >20 different IPs in 10 s |
| Network | Ping sweep (`ping_sweep`) | one source pings >10 different hosts in 10 s |
| Network | ICMP flood (`icmp_flood`) | >50 pings to one target in 5 s |
| Network | Smurf (`smurf`) | >2 pings to a broadcast IP (from `local_networks`) with the same forged sender in 10 s; attacker = MAC |
| Transport | Port scan (`port_scan`) | >15 distinct ports (non-ACK TCP) from one source to one target in 10 s |
| Transport | SYN flood (`syn_flood`) | >100 half-open to one IP:port in 5 s; `syn_flood.distributed` if >=10 sources and none sent half |
| Transport | Stealth scan (`stealth_scan`) | >5 NULL / FIN-only / Xmas (FPU) packets to one target in 10 s; reports the types |
| Application | Brute-force login (`brute_force`) | >10 SSH connections, or failed HTTP logins (ports 80, 8080), in 60 s |
| Application | DNS tunneling (`dns_tunnel`) | >5 suspicious names (name>100, label>40, or label>=30 chars with entropy>4.3) or >100 queries, per source in 60 s |
| Application | Web attack (`web_attack`) | HTTP request (ports 80/8080) containing a pattern from rules.yaml (SQLi/XSS), after URL-decoding + lower-casing |

A stealth scan of >15 ports also (correctly) raises a port scan alert.

Status: all phases are done: 1 (detector, synthetic PCAPs, tests), 2 (Streamlit dashboard, replay
mode, one-command demo), 2.5 (12 attacks, DB fix, scripted loopback live demo `livedemo/`),
3 (comparison with Suricata 8.0.3: `experiments/`, `results/`, `docs/`) and the final
phase (two separate Word reports in `reports/`, one per course; neither mentions the other course).
Alerts live in SQLite; detectors are modular; outputs are "sinks".

**Docs (one file per purpose, plain English, course concepts, no deep technical detail):**
README.md (install/run), docs/layerguard.md (the IDS), docs/modes.md (modes + live capture
from another computer), docs/comparison.md (vs Suricata, working + results),
docs/suricata_networks.md (CN view), docs/suricata_security.md (IS view), docs/testing.md
(method, reproduce), docs/sources.md. Don't add new scattered result/explanation files.

**Dashboard:** 5 tabs (Overview, Timeline, Alerts, Attackers, Attack guide), always the newest
run, no sidebar; filters only on the Alerts tab. Files: app.py, charts.py, style.py,
attack_guide.py, queries.py. Alert "explanation" texts are short plain-English sentences.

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
  brings pandas and Altair), matplotlib (result charts only). Avoid other libraries unless truly needed; if one is added, tell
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
- Python 3.14 in `.venv`. nmap is installed (by the user); no Node.js or sqlite3 CLI. The dashboard
  shows times in WSL's local time zone.
- systemd-resolved listens on **127.0.0.53 / 127.0.0.54** and forwards DNS to the internet:
  never send demo DNS there (livedemo/safety.py refuses them). 127.0.0.1:53 is free.
- Live SYN flood on lo only works against a listener with a FULL accept queue (Linux then drops
  SYNs silently; otherwise RSTs clear the half-open entries). livedemo's BusyServer does this.
- Scapy's default sniff socket (L2ListenSocket) also returns lo's duplicate "outgoing" copies;
  LayerGuard uses L2Socket on lo to skip them (verified from Scapy source, not yet live).
- Dashboard screenshots: headless Windows Chrome driven from Windows Python (stdlib only, via
  the DevTools protocol; plain `--screenshot` catches only the loading skeleton), with a
  throwaway profile in the Windows temp folder.

## Quick commands
```bash
source .venv/bin/activate
python -m pcapgen                           # (re)create synthetic PCAPs + ground truth
python -m layerguard --pcap data/pcaps/mixed.pcap
python -m layerguard --replay data/pcaps/mixed.pcap --speed 4
./demo.sh                                   # dashboard + replay of mixed.pcap (7 min @4x), :8501
streamlit run dashboard/app.py              # reads data/alerts.db
sudo .venv/bin/python -m layerguard --live lo                            # user runs this, not Claude
sudo .venv/bin/python -m livedemo          # scripted live attacks on 127.x (user runs this)
.venv/bin/python -m livedemo --dry-run      # rehearsal without sudo (no raw packets)
./stop_demo.sh                              # stop leftover dashboards/replays/live runs, free port 8501
pytest -v
```
