"""Colours, the page's CSS and small HTML snippets for the dashboard.

Streamlit draws most of the page itself; this file only adds colour and spacing.
How the colouring works: a Streamlit container created with `key="kpi_total"`
gets the CSS class `st-key-kpi_total`, so the CSS below can give each box its
own colour without any JavaScript.

SAFETY: text that comes from the database (addresses, alert texts) can contain
anything a packet contained, even HTML such as "<script>". Every such value is
passed through `esc()` before it is placed inside HTML.
"""
import html

# One colour per network layer, used the same way in every chart and card.
LAYER_COLOURS = {
    "Data Link": "#6366f1",     # indigo
    "Network": "#0ea5e9",       # sky blue
    "Transport": "#10b981",     # emerald green
    "Application": "#d946ef",   # pink-purple
}
# A short, plain description of each layer (shown on the overview and the guide)
LAYER_BLURBS = {
    "Data Link": "Devices talking on the same local network (MAC addresses, switches).",
    "Network": "Getting packets from one computer to another (IP addresses, ping).",
    "Transport": "Connections between programs (TCP ports and handshakes).",
    "Application": "The services people use (logins, websites, DNS names).",
}
LAYER_ICONS = {"Data Link": "🔌", "Network": "🌐", "Transport": "🚚", "Application": "💻"}

SEVERITY_COLOURS = {"high": "#ef4444", "medium": "#f97316", "low": "#eab308"}
SEVERITY_LABELS = {"high": "🔴 High", "medium": "🟠 Medium", "low": "🟡 Low"}
INK, MUTED, GRID = "#1f2340", "#6b7194", "#e6e8f2"


def esc(text) -> str:
    """Make any text safe to put inside HTML ("<" becomes "&lt;" and so on)."""
    return html.escape(str(text))


def slug(layer: str) -> str:
    """"Data Link" -> "data_link" (used in container keys and CSS class names)."""
    return layer.lower().replace(" ", "_")


def layer_chip(layer: str) -> str:
    """A small coloured label with the layer's name (static text written by us)."""
    return (f"<span class='lg-chip' style='background:{LAYER_COLOURS[layer]}'>"
            f"{LAYER_ICONS[layer]} {layer}</span>")


def _layer_css() -> str:
    """Per-layer card colours, generated so the four layers can't drift apart."""
    rules = []
    for layer, colour in LAYER_COLOURS.items():
        rules.append(f"""
        .st-key-layer_{slug(layer)} {{
            background: linear-gradient(180deg, {colour}1f 0%, #ffffff 55%);
            border: 1px solid {colour}55; border-top: 6px solid {colour};
            border-radius: 18px; padding: 14px 14px 10px 14px;
            box-shadow: 0 4px 14px {colour}22;
        }}
        .st-key-layer_{slug(layer)} [data-testid="stMetricValue"] {{ color: {colour}; }}
        .st-key-guide_{slug(layer)} {{
            border-left: 6px solid {colour}; border-radius: 14px;
            background: linear-gradient(90deg, {colour}14 0%, #ffffff 40%);
            padding: 10px 16px 14px 16px;
        }}""")
    return "\n".join(rules)


KPI_GRADIENTS = {
    "kpi_total": "linear-gradient(135deg, #6366f1, #8b5cf6)",
    "kpi_attackers": "linear-gradient(135deg, #0ea5e9, #6366f1)",
    "kpi_high": "linear-gradient(135deg, #f43f5e, #ef4444)",
    "kpi_medium": "linear-gradient(135deg, #fb923c, #f97316)",
    "kpi_low": "linear-gradient(135deg, #facc15, #eab308)",
}


def _kpi_css() -> str:
    return "\n".join(f"""
        .st-key-{key} {{
            background: {gradient}; border-radius: 18px; padding: 16px 20px;
            box-shadow: 0 6px 18px rgba(31, 35, 64, 0.15);
        }}
        .st-key-{key} [data-testid="stMetricLabel"] p,
        .st-key-{key} [data-testid="stMetricValue"],
        .st-key-{key} [data-testid="stTooltipIcon"] svg {{ color: #ffffff !important; }}"""
                     for key, gradient in KPI_GRADIENTS.items())


PAGE_CSS = """
<style>
.block-container { padding-top: 1.6rem; max-width: 1400px; }

/* --- banner at the top --- */
.lg-hero {
    background: linear-gradient(120deg, #4338ca 0%, #7c3aed 45%, #db2777 100%);
    border-radius: 22px; padding: 22px 28px; color: #ffffff;
    box-shadow: 0 10px 30px rgba(67, 56, 202, 0.25);
}
.lg-hero-title { font-size: 2.1rem; font-weight: 800; letter-spacing: -0.5px; }
.lg-hero-sub { font-size: 1.02rem; opacity: 0.92; margin-top: 2px; }
.lg-hero .lg-chip { border: 1px solid rgba(255,255,255,0.55); }

/* --- small coloured labels --- */
.lg-chip {
    display: inline-block; color: #ffffff; font-weight: 600; font-size: 0.8rem;
    padding: 2px 10px; border-radius: 999px; margin: 6px 6px 0 0; white-space: nowrap;
}
.lg-status {
    display: inline-flex; gap: 10px; align-items: center; flex-wrap: wrap;
    background: #ffffff; border: 1px solid #e6e8f2; border-radius: 999px;
    padding: 6px 16px; font-size: 0.9rem; color: #1f2340; margin: 4px 0 6px 0;
}
.lg-dot { width: 10px; height: 10px; border-radius: 50%; background: #10b981;
          box-shadow: 0 0 0 4px #10b98133; display: inline-block; }
.lg-dot.idle { background: #9ca3af; box-shadow: 0 0 0 4px #9ca3af33; }
.lg-muted { color: #6b7194; }

/* --- tabs --- */
.stTabs [data-baseweb="tab-list"] { gap: 6px; }
.stTabs [data-baseweb="tab"] {
    font-size: 1.02rem; font-weight: 600; padding: 8px 16px;
    border-radius: 12px 12px 0 0;
}

/* --- section titles and layer headers --- */
.lg-section { font-size: 1.25rem; font-weight: 750; color: #1f2340; margin: 18px 0 4px 0; }
.lg-layer-head { display: flex; justify-content: space-between; align-items: baseline; }
.lg-layer-name { font-size: 1.15rem; font-weight: 750; }
.lg-layer-total { font-size: 0.85rem; color: #6b7194; }
.lg-layer-blurb { font-size: 0.83rem; color: #6b7194; margin: 2px 0 8px 0; min-height: 2.4em; }
[class*="st-key-layer_"] [data-testid="stVerticalBlock"] { gap: 0.45rem; }
[class*="st-key-layer_"] [data-testid="stMetric"] {
    background: #ffffffd9; border-radius: 12px; padding: 4px 12px;
}
[class*="st-key-layer_"] [data-testid="stMetricValue"] { font-size: 1.7rem; font-weight: 700; }
[class*="st-key-kpi_"] [data-testid="stMetricValue"] { font-size: 2.3rem; font-weight: 800; }

/* --- alert and attacker cards --- */
.lg-card {
    background: #ffffff; border: 1px solid #e6e8f2; border-left: 6px solid #6366f1;
    border-radius: 14px; padding: 12px 16px; margin-bottom: 10px;
    box-shadow: 0 2px 8px rgba(31, 35, 64, 0.06);
}
.lg-card-top { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.lg-card-title { font-weight: 700; font-size: 1.02rem; color: #1f2340; }
.lg-card-text { margin-top: 4px; color: #1f2340; font-size: 0.95rem; }
.lg-card-meta { margin-top: 6px; font-size: 0.82rem; color: #6b7194; }
.lg-big { font-size: 1.8rem; font-weight: 800; line-height: 1; }

/* --- attack guide --- */
.lg-guide-title { font-weight: 700; font-size: 1.02rem; margin-bottom: 4px; }
.lg-guide-text { font-size: 0.93rem; color: #1f2340; }
.lg-guide-rule {
    margin-top: 8px; font-size: 0.85rem; background: #f5f7ff; border-radius: 10px;
    padding: 6px 10px; color: #1f2340;
}
""" + _kpi_css() + _layer_css() + "\n</style>"
