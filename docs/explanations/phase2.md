# LayerGuard Phase 2: dashboard, replay and demo, in plain English

Phase 1 built the detector. Phase 2 makes it easy to **see** and **demo**: a web dashboard,
a "real-time" replay mode, a one-command demo and an optional live demo on your own
machine. All numbers in this document come from real runs (see the end).

---

## 0. New words

| Term | Meaning |
|---|---|
| **Dashboard** | A web page that summarises data with numbers, charts and tables. |
| **Streamlit** | A Python library that turns a Python script into a web page, so we don't have to write HTML or JavaScript. **New dependency in Phase 2** (it also installs *pandas* for tables and *Altair* for charts). |
| **localhost / 127.0.0.1** | "This computer". A program listening on localhost can only be reached from the same machine. |
| **Port 8501** | The "door number" the dashboard listens on, so its address is `http://localhost:8501`. |
| **Loopback interface (`lo`)** | The virtual network card a computer uses to talk to itself. Traffic on it never leaves the machine. |
| **Replay** | Playing a recording back at its original pace instead of reading it as fast as possible. |
| **Sink** | Any output the engine sends alerts to: the terminal printer and the database are sinks. |
| **Read-only** | Allowed to read data but not to change it. The dashboard opens the database read-only. |
| **WSL mirrored networking** | A WSL setting (used on this laptop) where Linux shares Windows's network. `localhost` is the same address on both sides. |

---

## 1. What was added

```
dashboard/app.py         the dashboard page (Streamlit)
dashboard/queries.py     read-only SQL queries + counting helpers used by the page
.streamlit/config.toml   dashboard settings: localhost only, no usage statistics, light theme
layerguard/replay.py     replay mode (--replay FILE --speed X)
layerguard/demo.py       the one-command demo (started by ./demo.sh)
demo.sh                  tiny wrapper: uses the project's virtual environment and runs demo.py
layerguard/engine.py     now has a Sink base class and flushes the database once per second
layerguard/storage.py    can now save updated numbers while a run is still going
docs/screenshots/        dashboard screenshots for the report
tests/test_replay.py, test_dashboard_queries.py, test_dashboard_app.py,
tests/test_live_updates.py, test_loopback_live_format.py
                         15 new tests (+2 new ones in test_storage_and_cli.py)
```

---

## 2. How the dashboard gets its data

```
 PCAP / replay / live packets
            │
            ▼
   LayerGuard engine ──► detectors ──► alerts ──► AlertStore ──► data/alerts.db (SQLite file)
   (python -m layerguard ...)                         ▲                   │
                                                      │                   │ read-only
                                    new alert: saved at once              ▼
                                    bigger numbers: saved          dashboard/queries.py
                                    once per second                       │
                                                                          ▼
                                                                  dashboard/app.py ──► your browser
                                                                  (re-reads every 3 s)
```

1. **The engine writes.** When a rule fires, `AlertStore` saves the new alert to SQLite
   immediately. When the same attack keeps going (more repeats, a bigger peak such as
   "1000 ports" instead of "16"), the engine collects those changes and saves them **once per
   second**, not on every packet. A SYN flood repeats ~1400 times, and writing each one would
   slow everything down.
2. **The dashboard only reads.** `dashboard/queries.py` opens the database in read-only mode
   (`mode=ro`), so the dashboard *cannot* change or delete alerts. A test checks this.
3. **No detection in the dashboard.** The dashboard never looks at packets. It only counts
   rows that the engine already wrote (e.g. "how many alerts per layer?"). So the numbers on
   screen are exactly what the detector decided.
4. **Auto-refresh.** The data part of the page is a Streamlit *fragment* (a piece of the page
   Streamlit can re-run on its own) with `run_every=3s`: every 3 seconds it re-reads the
   database and redraws. The sidebar keeps its settings in the meantime.
5. **Safety of displayed text.** Alert text (which can contain things seen in packets, such
   as a web path) is shown in normal tables and charts, never as raw HTML. So a malicious
   packet can't inject code into the page (an attack called cross-site scripting).

---

## 3. What each part of the dashboard shows

The screenshots are in `docs/screenshots/`.

| Part | What it shows | Screenshot |
|---|---|---|
| **Header line** | Which database and analysis run you're looking at, when the page last refreshed, and a note if the run is a sped-up replay. | `02_summary_tiles.png` |
| **Summary tiles** | Total alerts, distinct attackers (counted by IP, or by MAC for ARP attacks; a spoofed SYN flood with no known source isn't counted), alerts per severity, and alerts per attack type. | `02_summary_tiles.png` |
| **Alerts by network layer** | The project's main idea: one bar per layer, drawn like the network stack (Application L7 on top, Data Link L2 at the bottom). All 4 layers are always listed, even at zero. Each layer has one colour, used the same way in every chart. | `03_alerts_by_layer_and_top_attackers.png` |
| **Top attackers** | Sources with the most alerts, which attacks they did (and on which layer), their worst severity, and when they were active. | same |
| **Timeline** | One row per layer. A dot marks when an alert first fired; the line shows how long that attack kept repeating. Hovering over a dot shows the details. | `04_timeline.png` |
| **Alerts table** | Newest first, with time, severity, attack (layer), source, target, the plain-English explanation, the number of grouped repeats and the exact rule that fired. Shows the newest 50 rows. | `05_alerts_table.png` |
| **The four attacks, in plain language** | One card per attack: its layer, what it is, and the rule that catches it. Meant for the demo audience. | `06_attack_info_panel.png` |
| **Sidebar** | Which database and run to show; filters by layer, attack type, severity and source (part of an IP or MAC); auto-refresh on/off and interval. Filters apply to the whole page. | `07_sidebar_filters.png`, `08_filtered_application_layer.png` |

---

## 4. How replay mode works

```bash
python -m layerguard --replay data/pcaps/mixed.pcap --speed 3
```

Normal `--pcap` analysis reads packets as fast as possible: `mixed.pcap` (5 minutes of
traffic) is analysed in about 1.5 seconds. That's useless for a live demo, because
everything appears at once. Replay mode instead **waits** before each packet:

```
wait until  (packet time − first packet time) ÷ speed  seconds have passed since the start
```

So with `--speed 3`, the 300-second recording plays in about 100 seconds, and the attacks
appear one after another. If the computer is busy and falls behind, it simply continues
without waiting.

**"As if happening now."** Each packet's timestamp is shifted so the recording starts at
the current time. The shift is one fixed whole number of seconds for every packet, so the
gaps between packets stay **exactly** the same. The detectors therefore make exactly the
same decisions as in normal analysis. A test replays `mixed.pcap` and checks that every
alert (attack, attacker, target, peak value, repeat count, explanation) is identical to
normal analysis apart from the time shift.

**Why the gaps are not divided by the speed.** If we squeezed the timestamps 3×, a port scan
spread over 30 s would look like 10 s to the rules, and the replay would raise alerts that
normal analysis doesn't. Keeping the original timing keeps the results honest.

**Side effect to know about.** At speeds above 1×, the alert times shown follow the
*recording's* clock, which runs faster than the real clock. Example from a real run: at 3×,
the SYN flood alert was stamped 09:51:15 while the wall clock said about 09:49:39. The
dashboard shows a "⏩ Sped-up replay" note in that case. With `--speed 1` the times match
the real clock.

Measured: `port_scan.pcap` (90 s of traffic) replayed at `--speed 6` took **14.5 s**
(90 ÷ 6 = 15).

---

## 5. The one-command demo (`./demo.sh`)

`./demo.sh` runs `python -m layerguard.demo` with the project's virtual environment. In order:

1. Checks port 8501 is free (if a dashboard is already running, it tells you how to stop it).
2. Generates the synthetic PCAPs if `data/pcaps/mixed.pcap` is missing.
3. Empties `data/alerts.db`.
4. Starts the dashboard in the background (its log goes to `data/dashboard.log`).
5. Waits until the dashboard answers its health check.
6. Prints the address to open and waits 15 s (press **Enter** to start straight away).
7. Replays `mixed.pcap` at 3× (about 100 s). Alerts are printed in the terminal and appear
   on the dashboard.
8. Leaves the dashboard running. **Ctrl+C** stops the replay (if still running) and the
   dashboard.

What the terminal looked like in a real run (started with `./demo.sh --wait 5`):
```
[1/3] Clearing old alerts in /home/.../Network-IDS/data/alerts.db
[2/3] Starting the dashboard (log: /home/.../Network-IDS/data/dashboard.log)
==========================================================================
 LayerGuard demo is running.

 1. Open the dashboard in your Windows browser:   http://localhost:8501
 2. The replay of mixed.pcap starts in 5 s at 3x speed (takes about 100 s).
    Press Enter to start it right away.

 Stop everything at any time with Ctrl+C.
==========================================================================
[3/3] Replaying mixed.pcap: alerts appear below AND on the dashboard.
...
 Replay finished: 6 alerts.
```
After Ctrl+C: `Stopping the dashboard... Demo stopped.` and port 8501 was free again.

**Opening it from Windows.** The dashboard listens on `localhost` only. On this laptop WSL
uses mirrored networking, so Windows and WSL share `localhost`, and
**http://localhost:8501** works in the Windows browser. This was checked from the Windows side:
the dashboard's health check answered `ok` and the page returned HTTP status 200.

---

## 6. Optional live-capture demo (loopback only)

The replay demo is the **main** demo: it is safe, repeatable and shows all four attacks.
The live demo is a bonus that proves LayerGuard also works on real packets. To stay within
the safety rules, it scans **only this machine** (127.0.0.1) and captures only on the
loopback interface `lo`.

> ⚠️ I (Claude) could not run this part: live capture needs `sudo`, and the project rules say
> only you run sudo. What I *could* check without sudo is listed under "What was verified".

### Commands (three terminals, all inside `~/Network-IDS`)

```bash
# Terminal 1: the dashboard, reading the LIVE database
source .venv/bin/activate
streamlit run dashboard/app.py -- --db data/live_alerts.db
#   then open http://localhost:8501 in the Windows browser

# Terminal 2: LayerGuard capturing on loopback (sudo asks for your Linux password)
sudo .venv/bin/python -m layerguard --live lo --db data/live_alerts.db --reset-db

# Terminal 3: install nmap once, then scan YOUR OWN machine
sudo apt update && sudo apt install -y nmap
nmap -sT -p 1-1000 127.0.0.1
```
`nmap -sT` is a "connect scan": it uses normal connections, so it doesn't need sudo.
(`nmap -sS` would need sudo.)

**No nmap?** This bash one-liner does a smaller scan (ports 1 to 100) of your own machine:
```bash
for p in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; done
```
(It finished in 0.1 s here.)

### What you should see

In terminal 2, within a moment of the scan:
```
[MEDIUM] 2026-...  PORT_SCAN  (L3/L4 Network/Transport)
    source : 127.0.0.1 / 00:00:00:00:00:00
    target : 127.0.0.1
    rule   : port_scan.distinct_ports: more than 15 ports within 10s
    why    : 127.0.0.1 tried 16 different ports on 127.0.0.1 in 0.0 seconds.
```
(MAC addresses on loopback are always all zeros.) On the dashboard, the alert appears under
**L3/L4 Network/Transport** within a few seconds. "Latest run" will show `live:lo`. As more
packets arrive, the alert's peak grows (e.g. "tried 1000 different ports", severity **high**).
Press **Ctrl+C** in terminal 2 to stop. It prints a summary and saves the final numbers.

This expected output is based on the detector's message format and the test below. It has
not yet been seen in a real capture. Please tell me what you actually get.

### What was verified (without sudo)
- Scapy reads loopback packets as Ethernet frames with zero MAC addresses, which LayerGuard's
  packet reader handles (checked in Scapy's source: loopback is mapped to Ethernet).
- A test builds packets in exactly that format (100 SYNs from 127.0.0.1 to closed ports, each
  answered with RST/ACK, the way a refused connection looks) and checks that exactly one
  port-scan alert from 127.0.0.1 is raised (`tests/test_loopback_live_format.py`).
- The live-capture code path (`capture_live` → `sniff()` → engine) was already tested in
  Phase 1 by replaying a PCAP through the same `sniff()` callback.
- Inside WSL nothing listens on ports 1–1000 of 127.0.0.1, so every probe is refused at once.
  WSL could not reach Windows's own localhost services in this setup, so the scan stays
  inside WSL.

### Limitations of live capture on WSL (in plain words)
- **sudo is required** to capture packets. Use `sudo .venv/bin/python`, not `sudo python`,
  or Python won't find Scapy.
- **The database file belongs to root** when created with sudo. That's why the live demo uses
  its own `data/live_alerts.db`. The dashboard can still read it. To write to it later
  without sudo: `sudo chown $USER data/live_alerts.db`.
- **Don't capture `eth0` for the demo.** With mirrored networking, `eth0` can show real traffic
  from your Wi-Fi/hotspot (privacy), and you'd only be able to "attack" yourself anyway.
- **Only the port scan is practical live.** ARP spoofing needs other real devices on a LAN; a SYN
  flood against your own laptop can make it sluggish; brute force would need an SSH or web
  login server running locally. That's why the replay demo stays the main demo.
- **Peak numbers update only while packets flow.** The once-per-second database update
  happens as packets are processed. If the network goes quiet right after the scan, the
  final peak appears when more packets arrive or when you press Ctrl+C.

---

## 7. A 2–3 minute demo script

**Before the audience arrives:** run `./demo.sh`, open `http://localhost:8501` in the browser,
and make the window full-screen. Don't press Enter yet. (If the 15 s wait runs out, just Ctrl+C
and start `./demo.sh` again, or use `./demo.sh --wait 600` to wait up to 10 minutes for Enter.)

| Time | Do | Say |
|---|---|---|
| 0:00 | Show the empty dashboard. Scroll to **"The four attacks, in plain language"**. | "LayerGuard is a rule-based intrusion detection system. It watches traffic and raises alerts; it never blocks anything. Each detector watches one network layer: ARP spoofing at the Data Link layer, port scans at Network/Transport, SYN floods at Transport, and password brute-forcing at the Application layer." |
| 0:20 | Scroll back up. Press **Enter** in the terminal. | "We're now replaying a five-minute recording of a small office network at three times speed. It's synthetic traffic, so it's safe and repeatable, and it contains all four attacks hidden in normal browsing." |
| ~0:35 | First alerts appear (about 13 s after Enter): the **L2 Data Link** bar. | "ARP spoofing: a device with MAC `de:ad:be:ef:00:66` claims to be the router. Our rule is simple: one IP address should never belong to two MAC addresses." |
| ~0:55 | **L3/L4** bar (≈33 s). Point at the alerts table row. | "A port scan: 192.168.1.70 tried 1000 different ports in 5 seconds. The rule is 'more than 15 ports in 10 seconds'." |
| ~1:10 | **L4** bar (≈50 s). Point at the *Repeats* column. | "A SYN flood: 1,400+ half-open connections. Notice 'Repeats': we group identical alerts so the operator gets one alert, not 1,400." |
| ~1:30 | **L7** bar (≈73–77 s). | "Brute-force logins: one attacker on SSH, another on the web login page, failing over and over." |
| ~1:45 | Replay done. Point at the **summary tiles** and the **layer chart**. | "Six alerts, five attackers, and every layer of the stack was hit. Every number here is read straight from the database the detector writes; the dashboard itself doesn't decide anything." |
| ~2:00 | In the sidebar, choose **Network layer → L7 Application**. Then clear it. | "Filters let an analyst focus on one layer, or one attacker." |
| ~2:20 | (Optional) mention testing. | "We also replay a recording of only normal traffic, full of tricky but harmless patterns: it produces zero alerts. All thresholds live in one YAML file, so the rules are easy to tune and explain." |

If someone asks about weaknesses: slow or distributed attacks can stay under the thresholds,
and encrypted (HTTPS) logins can't be inspected (see Phase 1, section 7).

---

## 8. Tests

`pytest -v` now runs **54 tests** (37 from Phase 1 + 17 new), and all pass. The new ones:

- `test_replay.py`: replay gives **identical** alerts to normal analysis (only the time is
  shifted); packets are released at the original pace divided by the speed; the shift keeps
  gaps exact; speed must be above 0. (A fake clock is used, so the test doesn't really wait.)
- `test_dashboard_queries.py`: the dashboard's database functions: runs listed newest first;
  filters by run, layer, attack, severity and source (and combinations); summary numbers;
  layer counts including zeros; top attackers ranking; a missing or empty database; the
  dashboard **cannot** modify the database; and a real `mixed.pcap` run (6 alerts, 5 attackers,
  layer counts 2/1/1/2).
- `test_dashboard_app.py`: runs the real dashboard page with Streamlit's built-in tester
  (no browser) and checks it shows the right numbers and handles "no database yet".
- `test_live_updates.py`: while an analysis is still running, the database already holds the
  peak values (this is what makes the dashboard update live).
- `test_loopback_live_format.py`: loopback-format packets trigger the port-scan rule.
- `test_storage_and_cli.py`: `--replay` works from the command line; `--speed 0` is rejected.

---

## 9. Screenshots

All taken automatically from the real dashboard after a `./demo.sh` run, using headless
Chrome on Windows (a browser without a window) at 1440 pixels wide:

| File | View |
|---|---|
| `01_dashboard_overview.png` | the whole page after the replay |
| `02_summary_tiles.png` | header and summary tiles |
| `03_alerts_by_layer_and_top_attackers.png` | layer chart + top attackers |
| `04_timeline.png` | timeline |
| `05_alerts_table.png` | alert table with explanations |
| `06_attack_info_panel.png` | the four attacks explained |
| `07_sidebar_filters.png` | sidebar (data source, filters, refresh) |
| `08_filtered_application_layer.png` | the page filtered to the L7 Application layer |
| `09_mid_replay_live.png` | partway through the replay: brute force (L7) hasn't happened yet |

**Worth capturing yourselves for the report:** the terminal while `./demo.sh` runs (name it
`10_demo_terminal.png`), and, if you do the live demo, the terminal and dashboard showing
the `127.0.0.1` port-scan alert (`11_live_loopback_alert.png`). On Windows: **Win+Shift+S**,
then save the image into `docs/screenshots/`.

---

## Where the numbers come from

- Windows reachability: a PowerShell web request from Windows to `http://localhost:8501`
  (health `ok`, status 200).
- Replay timing (14.5 s at 6×), demo output, mid-replay state (4 alerts after ~55 s) and the
  3× timestamp example: real runs during development on this laptop.
- Bash scan loop timing (0.1 s for 100 ports): a real run against 127.0.0.1 inside WSL.
- Test counts: `pytest -v` output.
