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

Later phases (not yet): web dashboard, comparison with Suricata, written report.
Code should be designed so these plug in easily (alerts live in SQLite; detectors are modular).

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
  (alerts), pytest (tests). Avoid other libraries unless truly needed; if one is added, tell the
  user and explain why.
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

## Quick commands
```bash
source .venv/bin/activate
python scripts/generate_pcaps.py            # (re)create synthetic PCAPs + ground truth
python -m layerguard --pcap data/pcaps/mixed.pcap
sudo .venv/bin/python -m layerguard --live eth0   # user runs this, not Claude
pytest -v
```
