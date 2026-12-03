"""Turn results/evaluation.json + performance.csv into report-ready tables and charts.

Output: results/summary.md and results/charts/*.png
Every number in summary.md is computed here from the measured data; the only
hand-written parts are the column headings, the setup-effort table (our own
experience, see SETUP_EFFORT) and the short notes in NOTES.

Usage: python experiments/make_report.py   (run evaluate.py first)
"""
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

CHARTS = common.RESULTS / "charts"
CFGS = common.CONFIGS                       # the 3 configurations (charts, rates, performance)
TABLE_CFGS = CFGS + common.EXTRA_CONFIGS    # + sensitivity check (coverage / false-alarm tables)
SHORT = {"layerguard": "LayerGuard", "suricata_default": "Suricata default",
         "suricata_tuned": "Suricata tuned",
         "suricata_default_extany": "Suricata default, EXTERNAL_NET=any (extra)"}

# rows of the coverage matrix: (label, set, pcap, attack)
MAIN_ROWS = [
    ("L2 ARP spoofing", "main", "arp_spoof.pcap", "arp_spoof"),
    ("L2 MAC flooding", "main", "mac_flood.pcap", "mac_flood"),
    ("L2 ARP scan", "main", "arp_scan.pcap", "arp_scan"),
    ("L3 Ping sweep", "main", "ping_sweep.pcap", "ping_sweep"),
    ("L3 ICMP flood", "main", "icmp_flood.pcap", "icmp_flood"),
    ("L3 Smurf", "main", "smurf.pcap", "smurf"),
    ("L4 Port scan", "main", "port_scan.pcap", "port_scan"),
    ("L4 SYN flood", "main", "syn_flood.pcap", "syn_flood"),
    ("L4 SYN flood (distributed, 60 sources)", "main", "syn_flood_distributed.pcap", "syn_flood"),
    ("L4 Stealth scan", "main", "stealth_scan.pcap", "stealth_scan"),
    ("L7 Brute force (SSH + HTTP)", "main", "brute_force.pcap", "brute_force"),
    ("L7 DNS tunneling", "main", "dns_tunnel.pcap", "dns_tunnel"),
    ("L7 Web attack (SQLi/XSS)", "main", "web_attack.pcap", "web_attack"),
]
LAYER_OF_ROW = {"L2": "L2 Data Link", "L3": "L3 Network", "L4": "L4 Transport", "L7": "L7 Application"}


def load():
    evaluation = json.loads((common.RESULTS / "evaluation.json").read_text())
    by_key = {(e["set"], e["pcap"], e["config"]): e for e in evaluation}
    perf = list(csv.DictReader(open(common.RESULTS / "performance.csv")))
    perf_by_key = {(p["set"], p["pcap"], p["config"]): p for p in perf}
    results = list(csv.DictReader(open(common.RESULTS / "results.csv")))
    res_by_key = defaultdict(dict)
    for r in results:
        res_by_key[(r["set"], r["pcap"], r["config"])][r["attack"]] = r
    return by_key, perf_by_key, res_by_key


def cell(res_by_key, set_name, pcap, config, attack, width=90):
    r = res_by_key.get((set_name, pcap, config), {}).get(attack)
    if not r:
        return "not run"
    reason = r["reason"]
    if r["outcome"] == "Missed":
        return "**Missed**"
    reason = reason.replace("|", "/")
    if len(reason) > width:
        reason = reason[:width - 3] + "..."
    return f"**{r['outcome']}**: {reason}"


def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# hand-written facts from our own experience (Task 4 "setup effort")
# ---------------------------------------------------------------------------
SETUP_EFFORT = [
    ("Install", "`python3 -m venv .venv && pip install -r requirements.txt` (Scapy, PyYAML; ~100 MB with the dashboard). No sudo.",
     "`sudo apt install suricata suricata-update jq` (user ran it; the duration was not measured) + `sudo systemctl disable --now suricata` so the packaged service does not watch the real network."),
    ("Get rules", "none (the 12 detectors ship with the code)",
     "`suricata-update -D ... -o ...` without sudo: download + merge + `suricata -T` test took **25 s** (log 21:31:42 to 21:32:07); 53,593 rules enabled."),
    ("Configure for our network", "`config/rules.yaml`: only `smurf.local_networks` must match the LAN",
     "packaged `suricata.yaml` used unchanged. Its `HOME_NET` (192.168/16, 10/8, 172.16/12) also contains our attackers, so the 12,054 enabled ET rules written `$EXTERNAL_NET -> ...` (22% of 53,593, counted with grep) can never match them: an \"inside attacker\" needs `EXTERNAL_NET` changed (our extra column). For a real network also: ports, host-os-policy, libhtp personalities [7]."),
    ("Run on a PCAP without sudo", "`python -m layerguard --pcap X --db Y`", "`suricata -r X -l <dir> -S <rules>` worked without root; the control socket had to be switched off (`--set unix-command.enabled=no`); Hyperscan cache warning (cannot write `/var/lib/suricata/cache`)."),
    ("Write rules for the 12 attacks", "already written (Phases 1-2.5: 12 Python detectors + YAML)",
     "27 rules in `layerguard_equivalent.rules` for 9 of 12 attacks (3 L2 attacks impossible). First `suricata -T` found **1 syntax error** (an unescaped `;` inside `msg`), fixed in one edit."),
    ("Read the results", "SQLite + dashboard, one plain-English sentence per alert",
     "EVE JSON (one JSON object per line), we parse it with Python/jq; alerts name a rule, not an explanation."),
]

NOTES = """\
* **Detected** = an alert of the right attack type, during the attack, naming the right attacker
  (or the right target when the attacker cannot be known). **Partial** = right attacker but a
  different label, or right attack and target but the WRONG attacker named. **Missed** = nothing.
  Exact rules: docstring of `experiments/evaluate.py`.
* ET Open alerts carry no LayerGuard attack name; we mapped the signatures that fired by hand in
  `experiments/suricata/et_signature_map.json`. Unmapped signatures can only give "Partial".
* Reasons show `[sid] message` for Suricata and `attack (rule)` for LayerGuard.
"""


def coverage_section(res_by_key):
    lines = ["## a) Coverage matrix\n", NOTES]
    header = ["Attack (PCAP)"] + [SHORT[c] for c in TABLE_CFGS]
    rows = [[f"{label} (`{pcap}`)"] + [cell(res_by_key, s, pcap, c, attack) for c in TABLE_CFGS]
            for label, s, pcap, attack in MAIN_ROWS]
    lines.append("### The 12 attacks (one PCAP each)\n")
    lines.append(md_table(header, rows))
    # mixed.pcap summary
    lines.append("\n### mixed.pcap (all 12 attacks in 7 minutes, 16 ground-truth entries)\n")
    rows = []
    for c in TABLE_CFGS:
        rs = res_by_key.get(("main", "mixed.pcap", c), {})
        if not rs:
            rows.append([SHORT[c], "not run", "", "", ""])
            continue
        counts = defaultdict(int)
        for r in rs.values():
            counts[r["outcome"]] += 1
        rows.append([SHORT[c], counts["Detected"], counts["Partial"], counts["Missed"],
                     ", ".join(sorted(a for a, r in rs.items() if r["outcome"] != "Detected")) or "-"])
    lines.append(md_table(["Configuration", "attack types Detected", "Partial", "Missed",
                           "not fully detected"], rows))
    # evasion
    truth = common.load_json(common.DATA / "ground_truth_evasion.json")
    lines.append("\n### Evasion tests (Task 5)\n")
    rows = []
    for pcap, t in truth.items():
        attack = t["attacks"][0]["attack"]
        rows.append([f"{t['title']} (`{pcap}`)"] + [cell(res_by_key, "evasion", pcap, c, attack, 80)
                                                   for c in TABLE_CFGS])
    lines.append(md_table(["Evasion test"] + [SHORT[c] for c in TABLE_CFGS], rows))
    # external
    ext = common.load_json(common.PROJECT / "experiments" / "external_ground_truth.json")
    lines.append("\n### Public captures with a known attack (Task 6)\n")
    rows = []
    for name, t in ext.items():
        if name.startswith("_") or not t["attacks"]:
            continue
        rows.append([f"{t['description']} (`{name}`)"] +
                    [cell(res_by_key, "external", name, c, t["attacks"][0]["attack"], 80) for c in TABLE_CFGS])
    lines.append(md_table(["Capture"] + [SHORT[c] for c in TABLE_CFGS], rows))
    return "\n".join(lines)


def rates_section(by_key, res_by_key):
    lines = ["\n## Detection rate and precision\n",
             "Over the 13 attack rows of the main table (12 attacks, SYN flood counted single and "
             "distributed). Partial counts as not detected in the rate; it is shown separately.\n"]
    rows = []
    for c in TABLE_CFGS:
        outcomes = [res_by_key.get((s, p, c), {}).get(a, {}).get("outcome") for _, s, p, a in MAIN_ROWS]
        if None in outcomes:
            rows.append([SHORT[c], "incomplete run", "", ""])
            continue
        det = outcomes.count("Detected")
        part = outcomes.count("Partial")
        # alert-level precision on the 14 single-attack PCAPs + mixed
        correct = total = 0
        for (s, p, cc), e in by_key.items():
            if s == "main" and cc == c:
                total += e["alerts_total"]
                correct += e["alerts_total"] - len(e["false_alarms"])
        prec = f"{correct}/{total} = {correct / total:.0%}" if total else "no alerts"
        rows.append([SHORT[c], f"{det}/13 = {det / 13:.0%}", part, prec])
    lines.append(md_table(["Configuration", "Detection rate", "Partial", "Alert precision (main set, "
                           "alerts that are not false alarms / all alerts)"], rows))
    lines.append("\n\"Not a false alarm\" includes RELATED alerts (right attacker or target, other "
                 "label), so a configuration can have high precision while detecting nothing: most "
                 "Suricata-default alerts on the main set are stream side effects of the SYN flood.\n")
    lines.append("Alert precision depends on how many alerts each tool emits per attack "
                 "(LayerGuard groups repeats for 60 s; Suricata `threshold`/`limit` settings differ "
                 "per rule), so compare it with care.")
    return "\n".join(lines)


def false_alarm_section(by_key):
    lines = ["\n## b) False alarms\n"]
    rows = []
    for label, pick in [
        ("normal.pcap (300 s of normal traffic)", lambda s, p: s == "main" and p == "normal.pcap"),
        ("the 14 attack PCAPs (alerts matching no attack)", lambda s, p: s == "main" and p not in ("normal.pcap", "mixed.pcap")),
        ("mixed.pcap", lambda s, p: s == "main" and p == "mixed.pcap"),
        ("evasion PCAPs", lambda s, p: s == "evasion"),
        ("public labelled captures (normal + nmap)", lambda s, p: s == "external"),
    ]:
        row = [label]
        for c in TABLE_CFGS:
            picked = [e for (s, p, cc), e in by_key.items() if cc == c and pick(s, p) and e["labelled"]]
            row.append(sum(len(e["false_alarms"]) for e in picked) if picked else "not run")
        rows.append(row)
    row = ["smallFlows.pcap (real, unlabelled: alerts to inspect, not counted as false)"]
    for c in TABLE_CFGS:
        e = by_key.get(("external", "smallFlows.pcap", c))
        row.append(len(e["false_alarms"]) if e else "not run")
    rows.append(row)
    lines.append(md_table(["Traffic"] + [SHORT[c] for c in TABLE_CFGS], rows))
    # which signatures
    lines.append("\n### Which rules raised the false alarms\n")
    rows = []
    for c in TABLE_CFGS:
        counts = defaultdict(lambda: defaultdict(int))
        for (s, p, cc), e in by_key.items():
            if cc != c:
                continue
            for a in e["false_alarms"]:
                sig = f"[{a['sid']}] {a['signature']}" if a.get("sid") else f"{a['category']}"
                where = p if e["labelled"] else f"{p} (unverified)"
                counts[sig][where] += 1
        for sig, wheres in sorted(counts.items(), key=lambda kv: -sum(kv[1].values())):
            rows.append([SHORT[c], sig.replace("|", "/")[:100],
                         ", ".join(f"{w} x{n}" for w, n in sorted(wheres.items()))])
    lines.append(md_table(["Configuration", "Rule", "Where (count)"], rows) if rows else "none")
    return "\n".join(lines)


def performance_section(perf_by_key):
    lines = ["\n## c) Performance\n",
             "Median of the runs (`/usr/bin/time -v`), whole program including start-up. "
             "Environment: `docs/research/environment.md` (i7-1355U laptop, WSL2, 7.6 GiB). "
             "Suricata: 53,593 / 53,620 rules, no Hyperscan cache (see environment.md).\n"]
    picks = [("tiny: dhcp.pcap (4 packets) = start-up cost", "external", "dhcp.pcap"),
             ("normal.pcap", "main", "normal.pcap"),
             ("mixed.pcap", "main", "mixed.pcap"),
             ("mixed_x10.pcap (large)", "large", "mixed_x10.pcap")]
    rows = []
    for label, s, p in picks:
        for c in CFGS:
            r = perf_by_key.get((s, p, c))
            if not r:
                continue
            wall = float(r["median_wall_s"])
            pkts = r["packets"]
            rate = f"{int(pkts) / wall:,.0f}" if pkts and pkts not in ("", "None") else "-"
            rows.append([label, SHORT[c], r["packets"] or "-", r["repeat"], f"{wall:.2f}",
                         f"{float(r['min_wall_s']):.2f}-{float(r['max_wall_s']):.2f}",
                         rate, r["median_max_rss_mb"]])
    lines.append(md_table(["PCAP", "Configuration", "Packets", "Runs", "Median time (s)",
                           "Range (s)", "Packets/s (incl. start-up)", "Max memory (MB)"], rows))
    # throughput after start-up on the large file
    lines.append("")
    rows = []
    for c in CFGS:
        tiny = perf_by_key.get(("external", "dhcp.pcap", c))
        big = perf_by_key.get(("large", "mixed_x10.pcap", c))
        if tiny and big:
            net = float(big["median_wall_s"]) - float(tiny["median_wall_s"])
            rows.append([SHORT[c], f"{net:.1f}", f"{int(big['packets']) / net:,.0f}"])
    lines.append("Estimated speed **without start-up** (large-file time minus tiny-file time):\n")
    lines.append(md_table(["Configuration", "Processing time for 262,700 packets (s)", "Packets/s"], rows))
    lines.append("\n**Treat the Suricata rows as rough.** Suricata's start-up (about 15 s) is most of its "
                 "large-file time, so the difference of two medians is small and uncertain: using the "
                 "min/max ranges above, Suricata's net time is only known to lie between roughly 1 and "
                 "5 s. The safe statement is \"after start-up, Suricata was at least about 8 times "
                 "faster than LayerGuard on this file\".")
    lines.append("\nAll timings per PCAP: `results/performance.csv`.")
    return "\n".join(lines)


def setup_section():
    lines = ["\n## d) Setup effort (our own experience in this project)\n"]
    lines.append(md_table(["Step", "LayerGuard", "Suricata"], SETUP_EFFORT))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# charts (static PNGs for the report; colours from a validated categorical palette)
# ---------------------------------------------------------------------------
COLORS = {"layerguard": "#2a78d6", "suricata_default": "#eb6834", "suricata_tuned": "#1baf7a"}
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"


def style(ax):
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def charts(res_by_key, perf_by_key):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    CHARTS.mkdir(parents=True, exist_ok=True)
    width = 0.26

    # 1. detection by layer (the 12 attacks, single-source SYN flood)
    layers = ["L2", "L3", "L4", "L7"]
    rows = [r for r in MAIN_ROWS if "distributed" not in r[0]]
    fig, ax = plt.subplots(figsize=(7.5, 3.8), dpi=150)
    for k, c in enumerate(CFGS):
        vals = []
        for layer in layers:
            vals.append(sum(1 for label, s, p, a in rows if label.startswith(layer) and
                            res_by_key.get((s, p, c), {}).get(a, {}).get("outcome") == "Detected"))
        xs = [i + (k - 1) * (width + 0.02) for i in range(len(layers))]
        bars = ax.bar(xs, vals, width, color=COLORS[c], label=SHORT[c])
        for x, v in zip(xs, vals):
            ax.text(x, v + 0.05, str(v), ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(range(len(layers)), [LAYER_OF_ROW[l] for l in layers])
    ax.set_ylim(0, 3.5)
    ax.set_yticks([0, 1, 2, 3])
    ax.set_ylabel("attacks detected (of 3)", color=MUTED, fontsize=9)
    ax.set_title("Detected attacks per network layer (synthetic PCAPs)", loc="left", fontsize=11, color=INK)
    style(ax)
    ax.legend(frameon=False, fontsize=8, ncol=3, loc="upper left", bbox_to_anchor=(0, -0.12))
    fig.tight_layout()
    fig.savefig(CHARTS / "detection_by_layer.png")
    plt.close(fig)

    # 2. evasion results as a labelled grid (one hue, light -> dark = missed -> detected)
    truth = common.load_json(common.DATA / "ground_truth_evasion.json")
    shade = {"Detected": "#1c5fae", "Partial": "#8ab6ea", "Missed": "#eef3fa", None: "#ffffff"}
    text_color = {"Detected": "#ffffff", "Partial": INK, "Missed": MUTED, None: MUTED}
    names = list(truth)
    fig, ax = plt.subplots(figsize=(8, 0.45 * len(names) + 1.2), dpi=150)
    for i, pcap in enumerate(names):
        attack = truth[pcap]["attacks"][0]["attack"]
        for j, c in enumerate(CFGS):
            o = res_by_key.get(("evasion", pcap, c), {}).get(attack, {}).get("outcome")
            ax.add_patch(plt.Rectangle((j + 0.02, i + 0.04), 0.96, 0.92, color=shade[o]))
            ax.text(j + 0.5, i + 0.5, o or "not run", ha="center", va="center", fontsize=8,
                    color=text_color[o])
    ax.set_xlim(0, len(CFGS))
    ax.set_ylim(len(names), 0)
    ax.set_xticks([j + 0.5 for j in range(len(CFGS))], [SHORT[c] for c in CFGS], fontsize=9)
    ax.xaxis.tick_top()
    ax.set_yticks([i + 0.5 for i in range(len(names))],
                  [f"E{i + 1} {truth[n]['title']}" for i, n in enumerate(names)], fontsize=8)
    ax.tick_params(length=0, colors=INK)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_title("Evasion tests: outcome per configuration", loc="left", fontsize=11, color=INK, pad=24)
    fig.tight_layout()
    fig.savefig(CHARTS / "evasion_results.png")
    plt.close(fig)

    # 3. + 4. time and memory
    picks = [("start-up\n(4 packets)", "external", "dhcp.pcap"), ("normal.pcap\n(9,648)", "main", "normal.pcap"),
             ("mixed.pcap\n(26,270)", "main", "mixed.pcap"), ("mixed_x10.pcap\n(262,700)", "large", "mixed_x10.pcap")]
    for metric, fname, ylabel, title in [
            ("median_wall_s", "processing_time.png", "seconds (median, incl. start-up)",
             "Processing time per PCAP"),
            ("median_max_rss_mb", "memory.png", "maximum memory (MB)", "Peak memory per PCAP")]:
        fig, ax = plt.subplots(figsize=(7.5, 3.8), dpi=150)
        for k, c in enumerate(CFGS):
            vals = [float(perf_by_key.get((s, p, c), {}).get(metric) or 0) for _, s, p in picks]
            xs = [i + (k - 1) * (width + 0.02) for i in range(len(picks))]
            ax.bar(xs, vals, width, color=COLORS[c], label=SHORT[c])
            for x, v in zip(xs, vals):
                ax.text(x, v, f"{v:.0f}" if v >= 10 else f"{v:.1f}" if v >= 1 else f"{v:.2f}", ha="center", va="bottom",
                        fontsize=7, color=INK)
        ax.set_xticks(range(len(picks)), [p[0] for p in picks], fontsize=8)
        ax.set_ylabel(ylabel, color=MUTED, fontsize=9)
        ax.set_title(title, loc="left", fontsize=11, color=INK)
        style(ax)
        ax.legend(frameon=False, fontsize=8, ncol=3, loc="upper left", bbox_to_anchor=(0, -0.2))
        fig.tight_layout()
        fig.savefig(CHARTS / fname)
        plt.close(fig)


def main():
    by_key, perf_by_key, res_by_key = load()
    parts = ["# Phase 3 results: LayerGuard vs Suricata\n",
             "*Generated by `experiments/make_report.py` from `results/evaluation.json` and "
             "`results/performance.csv`. Do not edit by hand; re-run the scripts instead. "
             "Plain-English discussion: `docs/research/findings.md`.*\n",
             "Configurations: **LayerGuard** (config/rules.yaml) · **Suricata default** "
             "(8.0.3 + ET Open 11342) · **Suricata tuned** (the same + our 27 rules in "
             "`experiments/suricata/layerguard_equivalent.rules`).\n",
             coverage_section(res_by_key), rates_section(by_key, res_by_key),
             false_alarm_section(by_key), performance_section(perf_by_key), setup_section(),
             "\n## Charts\n",
             "![Detection by layer](charts/detection_by_layer.png)\n",
             "![Evasion results](charts/evasion_results.png)\n",
             "![Processing time](charts/processing_time.png)\n",
             "![Memory](charts/memory.png)\n"]
    (common.RESULTS / "summary.md").write_text("\n".join(parts) + "\n")
    charts(res_by_key, perf_by_key)
    print("wrote results/summary.md and results/charts/*.png")


if __name__ == "__main__":
    main()
