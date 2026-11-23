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
from layerguard.config import load_config  # noqa: E402
from layerguard.paths import DB_PATH, in_project, short  # noqa: E402

# One colour per layer, used the same way in every chart (taken from a palette
# that is checked for colour-blind readers). Layer names are always written
# next to the colour too, so colour is never the only clue.
LAYER_COLOURS = {
    "L2 Data Link": "#2a78d6",      # blue
    "L3 Network": "#eb6834",        # orange
    "L4 Transport": "#1baf7a",      # aqua
    "L7 Application": "#eda100",    # yellow
}
SEVERITY_LABELS = {"high": "🔴 High", "medium": "🟠 Medium", "low": "🟡 Low"}
INK, MUTED, GRID = "#0b0b0b", "#898781", "#e1e0d9"

# Plain-language text for the info panel: (what the attack is, rule as text).
# The rule text is filled in from config/rules.yaml, so it always shows the
# thresholds that are really in use. (The dashboard only READS the rules file to
# explain it; all detection happens in LayerGuard's engine.)
ATTACK_INFO = {
    "arp_spoof": ("Devices find each other on the local network with ARP (\"who has "
                  "192.168.1.1?\"). Nobody checks the answers, so an attacker can claim to be "
                  "the router and secretly sit in the middle of the traffic.",
                  lambda c: "One IP address claimed by more than "
                            f"{c['arp_spoof']['max_macs_per_ip']} MAC address."),
    "mac_flood": ("A switch remembers which device (MAC address) is behind each of its "
                  "ports. Flooding it with thousands of fake MACs fills that memory, and "
                  "many switches then send everyone's traffic everywhere.",
                  lambda c: f"More than {c['mac_flood']['max_new_macs']} different source "
                            f"MACs in {c['mac_flood']['window_seconds']} s."),
    "arp_scan": ("Asking ARP \"who has this IP?\" for every address of the network quickly "
                 "lists all devices that are switched on, even firewalled ones.",
                 lambda c: f"One device asks for more than {c['arp_scan']['max_distinct_ips']} "
                           f"different IPs in {c['arp_scan']['window_seconds']} s."),
    "ping_sweep": ("Pinging every address of a network one after the other shows which "
                   "computers are alive: the first step before attacking them.",
                   lambda c: f"One source pings more than "
                             f"{c['ping_sweep']['max_distinct_hosts']} different hosts in "
                             f"{c['ping_sweep']['window_seconds']} s."),
    "icmp_flood": ("Sending pings as fast as possible: the victim must answer each one, "
                   "which eats its bandwidth and time.",
                   lambda c: f"More than {c['icmp_flood']['max_echo_requests']} pings to one "
                             f"target in {c['icmp_flood']['window_seconds']} s."),
    "smurf": ("Pings to the \"everyone\" (broadcast) address with the victim's address "
              "forged as sender: every host replies to the victim at once.",
              lambda c: f"More than {c['smurf']['max_broadcast_pings']} pings to a broadcast "
                        f"address in {c['smurf']['window_seconds']} s."),
    "port_scan": ("Before attacking, an attacker knocks on many \"doors\" (ports) of a "
                  "computer to find which services are running.",
                  lambda c: f"One source tries more than {c['port_scan']['max_distinct_ports']} "
                            f"different ports on one target in "
                            f"{c['port_scan']['window_seconds']} s."),
    "syn_flood": ("Every TCP connection starts with a 3-step handshake. A SYN flood starts "
                  "thousands of handshakes and never finishes them, so the server runs out "
                  "of room. A distributed flood spreads this over many senders.",
                  lambda c: f"More than {c['syn_flood']['max_half_open']} unfinished "
                            f"handshakes to one service in {c['syn_flood']['window_seconds']} s "
                            f"(distributed: from {c['syn_flood']['distributed_min_sources']}+ "
                            f"sources)."),
    "stealth_scan": ("A port scan using TCP flag combinations that normal programs never "
                     "send (NULL, FIN, Xmas), hoping simple filters won't notice.",
                     lambda c: f"More than {c['stealth_scan']['max_odd_packets']} NULL/FIN/Xmas "
                               f"packets to one target in "
                               f"{c['stealth_scan']['window_seconds']} s."),
    "brute_force": ("A program guesses passwords over and over against a login service such "
                    "as SSH or a website's login page.",
                    lambda c: "More than "
                              f"{c['brute_force']['services'][0]['max_attempts']} SSH "
                              "connections, or failed web logins, in "
                              f"{c['brute_force']['services'][0]['window_seconds']} s."),
    "dns_tunnel": ("Hiding data inside the names of DNS look-ups, to sneak it past firewalls "
                   "(almost every network lets DNS through).",
                   lambda c: f"More than {c['dns_tunnel']['max_suspicious_queries']} very "
                             f"long/random names, or more than {c['dns_tunnel']['max_queries']} "
                             f"queries, "
                             f"from one source in {c['dns_tunnel']['window_seconds']} s."),
    "web_attack": ("Typing database commands (SQL injection) or JavaScript (XSS) into a "
                   "web address or form, to steal data or attack other visitors.",
                   lambda c: "A web request containing a known attack pattern, e.g. "
                             + ", ".join(f"\"{p}\"" for p in
                                         c["web_attack"]["patterns"]["sql_injection"][:2]
                                         + c["web_attack"]["patterns"]["xss"][:1]) + "."),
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
LAYER_SCALE = alt.Scale(domain=q.LAYER_ORDER, range=[LAYER_COLOURS[l] for l in q.LAYER_ORDER])


def layer_chart(alerts):
    """One bar per attack (12), coloured by layer, Application at the top."""
    data = pd.DataFrame(q.counts_by_attack(alerts))
    data["label"] = data["layer"].str.split(" ").str[0] + "  ·  " + data["attack"]
    label_order = list(reversed(data["label"]))          # L7 attacks at the top
    y = alt.Y("label:N", sort=label_order, title=None,
              axis=alt.Axis(labelLimit=320, labelFontSize=13, labelColor=INK, ticks=False,
                            domain=False, labelPadding=10))
    bars = alt.Chart(data).mark_bar(cornerRadiusEnd=4, height=18).encode(
        x=alt.X("alerts:Q", title="Alerts", axis=alt.Axis(tickMinStep=1, format="d",
                                                          gridColor=GRID, labelColor=MUTED,
                                                          titleColor=MUTED)),
        y=y,
        # no legend: every label starts with its layer (L2/L3/L4/L7), and the
        # coloured layer names above the tiles act as the colour key
        color=alt.Color("layer:N", scale=LAYER_SCALE, legend=None),
        tooltip=[alt.Tooltip("layer:N", title="Layer"), alt.Tooltip("attack:N", title="Attack"),
                 alt.Tooltip("alerts:Q", title="Alerts")])
    labels = alt.Chart(data).mark_text(align="left", dx=6, fontSize=13, color=INK).encode(
        x="alerts:Q", y=y, text="alerts:Q")
    return (bars + labels).properties(height=alt.Step(30))   # 30 px per attack row


def row_label(attack: str) -> str:
    """"L4 · SYN flood": the layer number and the attack name."""
    return f"{q.LAYER_OF[attack].split(' ')[0]} · {q.ATTACK_TITLES[attack]}"


ROWS_TOP_DOWN = [row_label(a) for a in reversed(q.ATTACK_ORDER)]


def timeline_chart(alerts):
    rows = [{"Layer": a["layer"], "Attack": q.ATTACK_TITLES[a["attack"]],
             "Row": row_label(a["attack"]),
             "Start": local_time(a["timestamp"]),
             "End": local_time(a["last_seen"] or a["timestamp"]),
             "Source": a["attacker"], "Target": a["target"],
             "Severity": SEVERITY_LABELS.get(a["severity"], a["severity"]),
             "Repeats": a["repeat_count"], "What happened": a["explanation"]} for a in alerts]
    data = pd.DataFrame(rows)
    # one row per attack (all 12, even without alerts), Application at the top
    y = alt.Y("Row:N", sort=ROWS_TOP_DOWN, scale=alt.Scale(domain=ROWS_TOP_DOWN), title=None,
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
    return (spans + dots).properties(height=360)


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------
MAX_TABLE_ROWS = 50   # the alert table shows the newest 50 (charts and tiles use all)


def keep_together(text: str) -> str:
    """Non-breaking spaces stop a short label from wrapping onto several lines."""
    return text.replace(" ", "\u00a0")


def short_layer(layer: str) -> str:
    return layer.split(" ")[0]          # "L4 Transport" -> "L4"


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
                   help="Counted by IP address, or by MAC address for ARP/Smurf attacks. "
                        "Attacks with forged addresses only (MAC flood, distributed "
                        "SYN flood) have no known attacker.")
    for col, sev in zip(cols[2:], q.SEVERITY_ORDER):
        col.metric(SEVERITY_LABELS[sev], s["per_severity"][sev], border=True)
    # one column per layer, with that layer's 3 attacks underneath
    for col, layer in zip(st.columns(4), q.LAYER_ORDER):
        with col:
            st.markdown(layer_badge(layer), unsafe_allow_html=True)
            for attack in q.attacks_in(layer):
                st.metric(q.ATTACK_TITLES[attack], s["per_attack"][attack], border=True,
                          help=f"Layer: {layer}")


def layer_badge(layer: str) -> str:
    """A small coloured square + the layer name. Static text written by us (never
    database content), so the HTML is safe."""
    return (f"<span style='display:inline-block;width:10px;height:10px;border-radius:2px;"
            f"background:{LAYER_COLOURS[layer]};margin-right:6px'></span><b>{layer}</b>")


def info_panel():
    st.subheader("The twelve attacks, in plain language")
    st.caption("Three attacks per network layer. Rules are read from config/rules.yaml.")
    config = load_config()
    for col, layer in zip(st.columns(4), q.LAYER_ORDER):
        with col:
            st.markdown(layer_badge(layer), unsafe_allow_html=True)
            for attack in q.attacks_in(layer):
                what, rule = ATTACK_INFO[attack]
                with st.container(border=True):
                    st.markdown(f"**{q.ATTACK_TITLES[attack]}**")
                    st.write(what)
                    st.caption(f"Rule: {rule(config)}")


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
               "One row per attack, coloured by layer. Hover for details.")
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
