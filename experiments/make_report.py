"""Turn the measured results into the report charts (results/charts/*.png).

Reads results/results.csv (Detected / Partial / Missed per recording, tool and attack)
and results/performance.csv (timings). Every bar and cell comes from that measured
data. The written discussion of the results is docs/comparison.md.

Usage: python experiments/make_report.py   (run evaluate.py first)
"""
import csv
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import common  # noqa: E402
from layerguard.layers import LAYER_OF, LAYERS  # noqa: E402

CHARTS = common.RESULTS / "charts"
CFGS = common.CONFIGS                       # the 3 configurations shown in the charts
SHORT = {"layerguard": "LayerGuard", "suricata_default": "Suricata default",
         "suricata_tuned": "Suricata tuned"}

# The 12 single-attack recordings: (pcap, attack)
MAIN_ROWS = [
    ("arp_spoof.pcap", "arp_spoof"), ("mac_flood.pcap", "mac_flood"),
    ("arp_scan.pcap", "arp_scan"), ("ping_sweep.pcap", "ping_sweep"),
    ("icmp_flood.pcap", "icmp_flood"), ("smurf.pcap", "smurf"),
    ("port_scan.pcap", "port_scan"), ("syn_flood.pcap", "syn_flood"),
    ("stealth_scan.pcap", "stealth_scan"), ("brute_force.pcap", "brute_force"),
    ("dns_tunnel.pcap", "dns_tunnel"), ("web_attack.pcap", "web_attack"),
]


def load():
    perf = list(csv.DictReader(open(common.RESULTS / "performance.csv")))
    perf_by_key = {(p["set"], p["pcap"], p["config"]): p for p in perf}
    results = list(csv.DictReader(open(common.RESULTS / "results.csv")))
    res_by_key = defaultdict(dict)
    for r in results:
        res_by_key[(r["set"], r["pcap"], r["config"])][r["attack"]] = r
    return perf_by_key, res_by_key


# ---------------------------------------------------------------------------
# Project palette: navy #0a2947, cream #f3e4c9, sage #d3d4c0, brown #8b5e3c
COLORS = {"layerguard": "#0a2947", "suricata_default": "#8b5e3c", "suricata_tuned": "#6b7a45"}
INK, MUTED, GRID = "#0a2947", "#6b6a5c", "#e4dccb"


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
    fig, ax = plt.subplots(figsize=(7.5, 3.8), dpi=150)
    for k, c in enumerate(CFGS):
        vals = []
        for layer in LAYERS:
            vals.append(sum(1 for p, a in MAIN_ROWS if LAYER_OF[a] == layer and
                            res_by_key.get(("main", p, c), {}).get(a, {}).get("outcome") == "Detected"))
        xs = [i + (k - 1) * (width + 0.02) for i in range(len(LAYERS))]
        ax.bar(xs, vals, width, color=COLORS[c], label=SHORT[c])
        for x, v in zip(xs, vals):
            ax.text(x, v + 0.05, str(v), ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(range(len(LAYERS)), LAYERS)
    ax.set_ylim(0, 3.5)
    ax.set_yticks([0, 1, 2, 3])
    ax.set_ylabel("attacks detected (of 3)", color=MUTED, fontsize=9)
    ax.set_title("Detected attacks per network layer (synthetic PCAPs)", loc="left", fontsize=11, color=INK)
    style(ax)
    ax.legend(frameon=False, fontsize=8, ncol=3, loc="upper left", bbox_to_anchor=(0, -0.12))
    fig.tight_layout()
    fig.savefig(CHARTS / "detection_by_layer.png")
    plt.close(fig)

    # 2. evasion results as a labelled grid (light -> dark = missed -> detected)
    truth = common.load_json(common.DATA / "ground_truth_evasion.json")
    shade = {"Detected": "#0a2947", "Partial": "#d3d4c0", "Missed": "#f3e4c9", None: "#ffffff"}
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
    perf_by_key, res_by_key = load()
    charts(res_by_key, perf_by_key)
    print("wrote results/charts/*.png")


if __name__ == "__main__":
    main()
