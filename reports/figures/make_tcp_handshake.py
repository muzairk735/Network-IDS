"""Draw reports/figures/tcp_handshake.png: a normal TCP handshake next to a SYN flood.

Usage: python reports/figures/make_tcp_handshake.py   (needs matplotlib)
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OUT = Path(__file__).resolve().parent / "tcp_handshake.png"
# Project palette: navy #0a2947, cream #f3e4c9, sage #d3d4c0, brown #8b5e3c
INK, MUTED, LINE = "#0a2947", "#6b6a5c", "#a3a28f"
TO_SERVER, TO_CLIENT, ATTACK = "#0a2947", "#6b7a45", "#8b5e3c"


def lane(ax, x0, x1, title, left, right, messages, footer):
    """One sequence diagram: two vertical lifelines and slanted arrows between them."""
    ax.text((x0 + x1) / 2, 9.6, title, ha="center", va="center", fontsize=12.5,
            fontweight="bold", color=INK)
    for x, name in ((x0, left), (x1, right)):
        ax.text(x, 8.75, name, ha="center", va="center", fontsize=11.5, color=INK)
        ax.plot([x, x], [1.4, 8.3], color=LINE, lw=2)
    for y, label, to_right, colour in messages:
        start, end = (x0, x1) if to_right else (x1, x0)
        ax.annotate("", xy=(end, y - 0.55), xytext=(start, y),
                    arrowprops=dict(arrowstyle="-|>", color=colour, lw=2, mutation_scale=16,
                                    shrinkA=0, shrinkB=0))
        ax.text((x0 + x1) / 2, y + 0.25, label, ha="center", va="center", fontsize=11, color=INK)
    ax.text((x0 + x1) / 2, 0.75, footer, ha="center", va="center", fontsize=11, color=MUTED)


def main():
    fig, ax = plt.subplots(figsize=(12.4, 4.1), dpi=180)
    ax.set_xlim(0, 24.6)
    ax.set_ylim(0.3, 10.1)
    ax.axis("off")
    lane(ax, 2.0, 10.0, "Normal three-way handshake", "Client", "Server",
         [(7.65, "SYN", True, TO_SERVER), (6.2, "SYN/ACK", False, TO_CLIENT),
          (4.75, "ACK", True, TO_SERVER)],
         "Connection established")
    lane(ax, 14.5, 22.5, "SYN flood", "Attacker", "Server",
         [(7.65, "SYN from source port A", True, ATTACK), (6.55, "SYN/ACK", False, TO_CLIENT),
          (5.45, "SYN from source port B", True, ATTACK), (4.35, "SYN/ACK", False, TO_CLIENT)],
         "No final ACK: every connection stays half-open")
    fig.savefig(OUT, bbox_inches="tight", pad_inches=0.08, facecolor="white")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
