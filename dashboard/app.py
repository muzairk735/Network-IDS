"""LayerGuard web dashboard (Streamlit).

Start it from the project folder:
    streamlit run dashboard/app.py
    streamlit run dashboard/app.py -- --db other.db     (another database, for experiments)
Then open http://localhost:8501 in a browser.

How it works: Streamlit runs this script top to bottom and turns every
`st.something(...)` call into a part of the web page. The data part of the
page is wrapped in a "fragment" that Streamlit re-runs every few seconds,
so new alerts appear without pressing refresh.

The dashboard only READS the SQLite database (via dashboard/queries.py).
All detection happens in LayerGuard's engine, never here.
"""
import argparse
import sys
from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))   # lets Streamlit find the layerguard/ and dashboard/ packages
from dashboard import queries as q  # noqa: E402
from layerguard.paths import DB_PATH, in_project, short  # noqa: E402

# One colour per layer, used the same way in every chart (taken from a palette
# that is checked for colour-blind readers). Layer names are always written
# next to the colour too, so colour is never the only clue.
LAYER_COLOURS = {
    "L2 Data Link": "#2a78d6",              # blue
    "L3/L4 Network/Transport": "#eb6834",   # orange
    "L4 Transport": "#1baf7a",              # aqua
    "L7 Application": "#eda100",            # yellow
}
SEVERITY_LABELS = {"high": "🔴 High", "medium": "🟠 Medium", "low": "🟡 Low"}
INK, MUTED, GRID = "#0b0b0b", "#898781", "#e1e0d9"

ATTACK_INFO = {
    "arp_spoof": ("L2 Data Link",
                  "Devices find each other on the local network with ARP (\"who has "
                  "192.168.1.1?\"). Nobody checks the answers, so an attacker can claim to be "
                  "the router and secretly sit in the middle of the traffic.",
                  "One IP address claimed by more than one MAC address."),
    "port_scan": ("L3/L4 Network/Transport",
                  "Before attacking, an attacker knocks on many \"doors\" (ports) of a "
                  "computer to find which services are running.",
                  "One source tries more than 15 different ports on one target in 10 s."),
    "syn_flood": ("L4 Transport",
                  "Every TCP connection starts with a 3-step handshake. A SYN flood starts "
                  "thousands of handshakes and never finishes them, so the server runs out "
                  "of room for real users.",
                  "More than 100 unfinished (half-open) handshakes to one service in 5 s."),
    "brute_force": ("L7 Application",
                    "A program guesses passwords over and over against a login service such "
                    "as SSH or a website's login page.",
                    "More than 10 SSH connections, or 10 failed web logins, in 60 s."),
}


def default_db_path() -> str:
    """The database given after `--` on the command line, else LayerGuard's one
    fixed database (data/alerts.db inside the project, see layerguard/paths.py).

    Shown relative to the project folder when possible (e.g. "data/alerts.db"), which is
    shorter and doesn't reveal your home folder name in screenshots.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(DB_PATH))
    args, _ = parser.parse_known_args(sys.argv[1:])
    return short(in_project(args.db))


def resolve_db(path_text: str) -> Path:
    """Relative paths are taken from the project folder, wherever Streamlit was started."""
    return in_project(path_text)


def local_time(ts: float) -> datetime:
    """Unix time -> this computer's local time (naive, so charts show it as-is)."""
    return datetime.fromtimestamp(ts)


TZ_NAME = datetime.now().astimezone().strftime("%Z")


# --------------------------------------------------------------------------
# Sidebar: where to read from, filters, refresh
# --------------------------------------------------------------------------
def sidebar() -> dict:
    st.sidebar.header("Data")
    db_text = st.sidebar.text_input("Alert database", value=default_db_path(),
                                    help="The SQLite file LayerGuard writes alerts into "
                                         "(relative to the project folder).")
    db_path = resolve_db(db_text)
    runs = q.list_runs(db_path)
    choices = ["Latest run", "All runs"] + [r["run_id"] for r in runs]
    labels = {r["run_id"]: f"{r['run_id'][:19].replace('T', ' ')} UTC · {r['input_source']} "
                           f"({r['alerts']})" for r in runs}
    run_choice = st.sidebar.selectbox("Analysis run", choices,
                                      format_func=lambda c: labels.get(c, c),
                                      help="Each LayerGuard run (one PCAP, replay or live "
                                           "capture) is stored separately.")

    st.sidebar.header("Filters")
    st.sidebar.caption("Filters apply to the whole page.")
    layers = st.sidebar.multiselect("Network layer", q.LAYER_ORDER)
    attacks = st.sidebar.multiselect("Attack type", q.ATTACK_ORDER,
                                     format_func=lambda a: q.ATTACK_TITLES[a])
    severities = st.sidebar.multiselect("Severity", q.SEVERITY_ORDER,
                                        format_func=lambda s: SEVERITY_LABELS[s])
    source = st.sidebar.text_input("Source contains", placeholder="e.g. 192.168.1.70 or de:ad",
                                   help="Part of the attacker's IP or MAC address.")

    st.sidebar.header("Refresh")
    auto = st.sidebar.toggle("Auto-refresh", value=True)
    every = st.sidebar.select_slider("Every (seconds)", [2, 3, 5, 10], value=3, disabled=not auto)
    return {"db_path": db_path, "db_text": db_text, "runs": runs, "run_choice": run_choice, "layers": layers,
            "attacks": attacks, "severities": severities, "source": source.strip(),
            "auto": auto, "every": every}


def selected_run(settings):
    if settings["run_choice"] == "All runs":
        return None, "all runs"
    if settings["run_choice"] == "Latest run":
        runs = q.list_runs(settings["db_path"])   # re-read: a new run may have started
        if not runs:
            return None, "latest run"
        return runs[0]["run_id"], f"latest run ({runs[0]['input_source']})"
    run = next((r for r in settings["runs"] if r["run_id"] == settings["run_choice"]), None)
    return settings["run_choice"], f"run {settings['run_choice'][:19]} ({run['input_source'] if run else '?'})"


# --------------------------------------------------------------------------
# Charts
# --------------------------------------------------------------------------
STACK_TOP_DOWN = list(reversed(q.LAYER_ORDER))   # L7 at the top, like a network stack
LAYER_SCALE = alt.Scale(domain=q.LAYER_ORDER, range=[LAYER_COLOURS[l] for l in q.LAYER_ORDER])


def layer_chart(alerts):
    data = pd.DataFrame(q.counts_by_layer(alerts))
    data["label"] = data["layer"] + "  ·  " + data["attack"]
    label_order = [data.set_index("layer").loc[l, "label"] for l in STACK_TOP_DOWN]
    y = alt.Y("label:N", sort=label_order, title=None,
              axis=alt.Axis(labelLimit=320, labelFontSize=13, labelColor=INK, ticks=False,
                            domain=False, labelPadding=10))
    bars = alt.Chart(data).mark_bar(cornerRadiusEnd=4, height=30).encode(
        x=alt.X("alerts:Q", title="Alerts", axis=alt.Axis(tickMinStep=1, format="d",
                                                          gridColor=GRID, labelColor=MUTED,
                                                          titleColor=MUTED)),
        y=y,
        color=alt.Color("layer:N", scale=LAYER_SCALE, legend=None),
        tooltip=[alt.Tooltip("layer:N", title="Layer"), alt.Tooltip("attack:N", title="Attack"),
                 alt.Tooltip("alerts:Q", title="Alerts")])
    labels = alt.Chart(data).mark_text(align="left", dx=6, fontSize=13, color=INK).encode(
        x="alerts:Q", y=y, text="alerts:Q")
    return (bars + labels).properties(height=230)


def timeline_chart(alerts):
    rows = [{"Layer": a["layer"], "Attack": q.ATTACK_TITLES[a["attack"]],
             "Start": local_time(a["timestamp"]),
             "End": local_time(a["last_seen"] or a["timestamp"]),
             "Source": a["attacker"], "Target": a["target"],
             "Severity": SEVERITY_LABELS.get(a["severity"], a["severity"]),
             "Repeats": a["repeat_count"], "What happened": a["explanation"]} for a in alerts]
    data = pd.DataFrame(rows)
    y = alt.Y("Layer:N", sort=STACK_TOP_DOWN, scale=alt.Scale(domain=STACK_TOP_DOWN), title=None,
              axis=alt.Axis(labelFontSize=12, labelColor=INK, ticks=False, domain=False,
                            labelLimit=220, labelPadding=8))
    x = alt.X("Start:T", title=f"Time ({TZ_NAME})",
              axis=alt.Axis(format="%H:%M:%S", gridColor=GRID, labelColor=MUTED, titleColor=MUTED))
    colour = alt.Color("Layer:N", scale=LAYER_SCALE, legend=None)
    tooltip = ["Attack", "Layer", alt.Tooltip("Start:T", format="%H:%M:%S", title="First alert"),
               alt.Tooltip("End:T", format="%H:%M:%S", title="Last repeat"),
               "Source", "Target", "Severity", "Repeats", "What happened"]
    # a line from the first alert to the last repeat shows how long the attack lasted
    spans = alt.Chart(data).mark_rule(strokeWidth=3, strokeCap="round").encode(
        x=x, x2="End:T", y=y, color=colour, tooltip=tooltip)
    dots = alt.Chart(data).mark_circle(size=140, opacity=1, stroke="white", strokeWidth=2).encode(
        x=x, y=y, color=colour, tooltip=tooltip)
    return (spans + dots).properties(height=220)


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------
MAX_TABLE_ROWS = 50   # the alert table shows the newest 50 (charts and tiles use all)


def keep_together(text: str) -> str:
    """Non-breaking spaces stop a short label from wrapping onto several lines."""
    return text.replace(" ", "\u00a0")


def short_layer(layer: str) -> str:
    return layer.split(" ")[0]          # "L3/L4 Network/Transport" -> "L3/L4"


def alerts_table(alerts):
    newest_first = list(reversed(alerts))[:MAX_TABLE_ROWS]
    rows = [{"Time": f"{local_time(a['timestamp']):%H:%M:%S}",
             "Severity": keep_together(SEVERITY_LABELS.get(a["severity"], a["severity"])),
             "Attack (layer)": keep_together(f"{q.ATTACK_TITLES[a['attack']]} ({short_layer(a['layer'])})"),
             "Source": a["attacker"],
             "Target": a["target"],
             "What happened": a["explanation"],
             "Repeats": a["repeat_count"],
             # "\u200b" is an invisible "you may break the line here" mark, so long
             # rule names like brute_force.http-login can wrap after the dot
             "Rule that fired": a["rule"].replace(".", ".\u200b", 1)}
            for a in newest_first]
    # st.table wraps long text, so the plain-English explanation is always fully visible.
    # Give the explanation a minimum width (pandas "Styler", part of pandas).
    styled = pd.DataFrame(rows).style.set_properties(subset=["What happened"],
                                                    **{"min-width": "260px"})
    st.table(styled, hide_index=True, border="horizontal")
    if len(alerts) > MAX_TABLE_ROWS:
        st.caption(f"Showing the newest {MAX_TABLE_ROWS} of {len(alerts)} alerts. "
                   "Use the filters to narrow down.")


def attackers_table(alerts):
    rows = [{"Attacker": t["attacker"], "Alerts": t["alerts"],
             "Attacks (layer)": ", ".join(
                 f"{q.ATTACK_TITLES[attack]} ({short_layer(q.LAYER_OF[attack])})"
                 for attack in t["attacks"]),
             "Worst": SEVERITY_LABELS[t["worst_severity"]],
             "Active": f"{local_time(t['first_seen']):%H:%M:%S}–{local_time(t['last_seen']):%H:%M:%S}"}
            for t in q.top_attackers(alerts)]
    st.table(pd.DataFrame(rows), hide_index=True, border="horizontal")


# --------------------------------------------------------------------------
# Page
# --------------------------------------------------------------------------
def summary_tiles(alerts):
    s = q.summarize(alerts)
    cols = st.columns(5)
    cols[0].metric("Total alerts", s["total"], border=True)
    cols[1].metric("Distinct attackers", s["distinct_attackers"], border=True,
                   help="Counted by IP address, or by MAC address for ARP attacks.")
    for col, sev in zip(cols[2:], q.SEVERITY_ORDER):
        col.metric(SEVERITY_LABELS[sev], s["per_severity"][sev], border=True)
    cols = st.columns(4)
    for col, attack in zip(cols, q.ATTACK_ORDER):
        col.metric(q.ATTACK_TITLES[attack], s["per_attack"][attack], border=True,
                   help=f"Layer: {q.LAYER_OF[attack]}")


def info_panel():
    st.subheader("The four attacks, in plain language")
    cols = st.columns(4)
    for col, attack in zip(cols, q.ATTACK_ORDER):
        layer, what, rule = ATTACK_INFO[attack]
        with col.container(border=True):
            # Static text written by us (never database content), so HTML is safe here.
            st.markdown(f"<span style='display:inline-block;width:10px;height:10px;"
                        f"border-radius:2px;background:{LAYER_COLOURS[layer]};margin-right:6px'>"
                        f"</span><b>{layer}</b>", unsafe_allow_html=True)
            st.markdown(f"**{q.ATTACK_TITLES[attack]}**")
            st.write(what)
            st.caption(f"Rule: {rule}")


def render(settings):
    run_id, run_text = selected_run(settings)
    alerts = q.load_alerts(settings["db_path"], run_id=run_id, layers=settings["layers"],
                           attacks=settings["attacks"], severities=settings["severities"],
                           source=settings["source"])
    refresh = f"auto-refresh every {settings['every']} s" if settings["auto"] else "auto-refresh off"
    st.caption(f"Showing **{run_text}** from `{settings['db_text']}` · "
               f"updated {datetime.now():%H:%M:%S} {TZ_NAME} · {refresh}")
    if "replay:" in run_text and "@1x" not in run_text:
        st.caption("⏩ Sped-up replay: alert times follow the recording's own clock, "
                   "which runs faster than the real clock.")

    summary_tiles(alerts)
    if not alerts:
        st.info("No alerts to show yet. Start an analysis (for example "
                "`python -m layerguard --replay data/pcaps/mixed.pcap`) and they will "
                "appear here automatically.")

    left, right = st.columns([1, 1], gap="large")
    with left:
        st.subheader("Alerts by network layer")
        st.caption("Each detector watches one layer of the network stack. "
                   "Application (L7) is at the top, Data Link (L2) at the bottom.")
        st.altair_chart(layer_chart(alerts), width="stretch")
    with right:
        st.subheader("Top attackers")
        st.caption("Sources with the most alerts.")
        if alerts:
            attackers_table(alerts)
        else:
            st.write("None yet.")

    st.subheader("Timeline")
    st.caption("Each dot is an alert; the line shows how long the attack kept repeating. "
               "Hover for details.")
    if alerts:
        st.altair_chart(timeline_chart(alerts), width="stretch")
    else:
        st.write("Nothing to plot yet.")

    st.subheader(f"Alerts ({len(alerts)})")
    st.caption("Newest first. \"Repeats\" = identical alerts grouped into one to avoid spam.")
    if alerts:
        alerts_table(alerts)


def main():
    st.set_page_config(page_title="LayerGuard dashboard", page_icon="🛡️", layout="wide")
    st.title("🛡️ LayerGuard")
    st.markdown("**Layer-aware, rule-based network intrusion detection.** "
                "LayerGuard only watches and alerts; it never blocks traffic.")
    settings = sidebar()
    # Only this part re-runs on the timer; the sidebar keeps its state.
    run_every = f"{settings['every']}s" if settings["auto"] else None
    st.fragment(run_every=run_every)(render)(settings)
    st.divider()
    info_panel()


main()
