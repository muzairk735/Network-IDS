"""Draw reports/figures/architecture.png: how a packet flows through LayerGuard.

Usage: python reports/figures/make_architecture.py   (needs matplotlib)
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

OUT = Path(__file__).resolve().parent / "architecture.png"
INK, MUTED, EDGE, FILL = "#0a2947", "#6b6a5c", "#a3a28f", "#f6eedd"   # palette: navy, sage, cream
# Same layer colours as the dashboard (dashboard/style.py)
LAYERS = [("Application", "#8b5e3c", "Brute-force login · DNS tunneling\nWeb attack"),
          ("Transport", "#6b7a45", "Port scan · SYN flood\nStealth scan"),
          ("Network", "#3d6e8f", "Ping sweep · ICMP flood\nSmurf attack"),
          ("Data Link", "#0a2947", "ARP spoofing · MAC flooding\nARP scan")]


def box(ax, x, y, w, h, title, sub=None, fill=FILL, size=11):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.08",
                                facecolor=fill, edgecolor=EDGE, linewidth=1.6))
    if sub:
        ax.text(x + w / 2, y + h * 0.62, title, ha="center", va="center", fontsize=size,
                fontweight="bold", color=INK)
        ax.text(x + w / 2, y + h * 0.3, sub, ha="center", va="center", fontsize=8.5, color=MUTED)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=size,
                fontweight="bold", color=INK)


def arrow(ax, start, end):
    ax.annotate("", xy=end, xytext=start,
                arrowprops=dict(arrowstyle="-|>", color=INK, lw=1.6, mutation_scale=14))


def main():
    fig, ax = plt.subplots(figsize=(10.05, 4.75), dpi=190)
    ax.set_xlim(0, 15.6)
    ax.set_ylim(0, 7.1)
    ax.axis("off")

    # inputs
    for y, (title, sub) in zip((4.7, 3.2, 1.7), [("PCAP file", "recorded packets"),
                                                  ("Replay", "recorded pace"),
                                                  ("Live capture", "network interface")]):
        box(ax, 0.15, y, 2.45, 1.1, title, sub, size=10.5)
        arrow(ax, (2.6, y + 0.55), (3.3, 3.75))
    box(ax, 3.3, 3.0, 2.45, 1.55, "Packet reader", "one simple record\nper packet", size=10.5)
    arrow(ax, (5.75, 3.78), (6.3, 3.78))

    # detection engine with the four layers
    ax.add_patch(FancyBboxPatch((6.3, 1.15), 4.6, 5.25, boxstyle="round,pad=0,rounding_size=0.08",
                                facecolor="white", edgecolor=EDGE, linewidth=1.6))
    ax.text(8.6, 6.0, "Detection engine: 12 rules", ha="center", va="center", fontsize=11.5,
            fontweight="bold", color=INK)
    for i, (name, colour, attacks) in enumerate(LAYERS):
        y = 4.65 - i * 1.13
        ax.add_patch(plt.Rectangle((6.48, y), 4.25, 1.0, facecolor=FILL, edgecolor="none"))
        ax.add_patch(plt.Rectangle((6.48, y), 0.13, 1.0, facecolor=colour, edgecolor="none"))
        ax.text(6.78, y + 0.77, name, ha="left", va="center", fontsize=10, fontweight="bold",
                color=colour)
        ax.text(6.78, y + 0.32, attacks, ha="left", va="center", fontsize=7.8, color=MUTED,
                linespacing=1.25)
    box(ax, 6.3, 0.05, 4.6, 0.72, "rules.yaml: limits and time windows", size=9.5)
    arrow(ax, (8.6, 0.77), (8.6, 1.15))

    # alerts and outputs
    arrow(ax, (10.9, 3.78), (11.4, 3.78))
    box(ax, 11.4, 3.0, 1.75, 1.55, "Alert\ngrouping", size=10.5)
    box(ax, 13.6, 4.7, 1.95, 1.1, "Terminal", "text alerts", size=10.5)
    box(ax, 13.6, 2.45, 1.95, 1.1, "Database", "SQLite", size=10.5)
    box(ax, 13.6, 0.55, 1.95, 1.1, "Dashboard", "read-only", size=10.5)
    arrow(ax, (13.15, 4.2), (13.6, 5.1))
    arrow(ax, (13.15, 3.4), (13.6, 3.0))
    arrow(ax, (14.575, 2.45), (14.575, 1.65))

    fig.savefig(OUT, bbox_inches="tight", pad_inches=0.08, facecolor="white")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
