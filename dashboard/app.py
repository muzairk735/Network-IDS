"""LayerGuard web dashboard (Streamlit).

Start it from the project folder:
    streamlit run dashboard/app.py
    streamlit run dashboard/app.py -- --db other.db     (another database, for experiments)
Then open http://localhost:8501 in a browser.

How it works: Streamlit runs this script top to bottom and turns every
`st.something(...)` call into a part of the web page. The page has five tabs
(Overview, Timeline, Alerts, Attackers, Attack guide). Everything below the
banner is a "fragment" that Streamlit re-runs every few seconds, so new alerts
appear without pressing refresh. It always shows the newest analysis run.

The dashboard only READS the SQLite database (via dashboard/queries.py).
All detection happens in LayerGuard's engine, never here.
Small helper files: style.py (colours, CSS), charts.py (charts),
attack_guide.py (plain-language attack explanations).
"""
import argparse
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))   # lets Streamlit find the layerguard/ and dashboard/ packages
from dashboard import charts  # noqa: E402
from dashboard import queries as q  # noqa: E402
from dashboard.attack_guide import ATTACK_INFO  # noqa: E402
from dashboard.style import (LAYER_BLURBS, LAYER_COLOURS, LAYER_ICONS, PAGE_CSS,  # noqa: E402
                             SEVERITY_COLOURS, SEVERITY_LABELS, esc, layer_chip, slug)
from layerguard.config import load_config  # noqa: E402
from layerguard.paths import DB_PATH, in_project, short  # noqa: E402

TABS = ["🏠 Overview", "⏱️ Timeline", "🚨 Alerts", "🎯 Attackers", "📚 Attack guide"]
MAX_TABLE_ROWS = 50   # the alert table shows the newest 50 (tiles and charts use all)
LATEST_CARDS = 5      # newest alerts shown as cards on the overview


def database_path() -> Path:
    """The database given after `--` on the command line, else LayerGuard's one
    fixed database (data/alerts.db inside the project, see layerguard/paths.py)."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(DB_PATH))
    args, _ = parser.parse_known_args(sys.argv[1:])
    return in_project(args.db)


def section(title: str):
    st.markdown(f"<div class='lg-section'>{title}</div>", unsafe_allow_html=True)


# --------------------------------------------------------------------------
# Top of the page
# --------------------------------------------------------------------------
def banner():
    chips = "".join(layer_chip(layer) for layer in q.LAYER_ORDER)
    st.markdown(f"""<div class="lg-hero">
        <div class="lg-hero-title">🛡️ LayerGuard</div>
        <div class="lg-hero-sub">Watches network traffic and raises an alert when it spots
        one of 12 attacks, sorted by the network layer each attack abuses.
        It only warns; it never blocks anything.</div>
        <div>{chips}</div></div>""", unsafe_allow_html=True)


def refresh_settings() -> str | None:
    """A small settings menu. Returns how often to refresh, e.g. "3s", or None (off)."""
    with st.popover("⚙️ Refresh", width="stretch"):
        auto = st.toggle("Update automatically", value=True)
        every = st.select_slider("Every (seconds)", [2, 3, 5, 10], value=3, disabled=not auto)
    return f"{every}s" if auto else None


def status_line(run):
    """What is being analysed right now, and when the page last updated."""
    now = f"{datetime.now():%H:%M:%S} {charts.TZ_NAME}"
    if run:
        text = (f"<span class='lg-dot'></span><b>Analysing:</b> {esc(run['input_source'])}"
                f"<span class='lg-muted'>· updated {now}</span>")
    else:
        text = (f"<span class='lg-dot idle'></span><b>Waiting for LayerGuard to start</b>"
                f"<span class='lg-muted'>· updated {now}</span>")
    st.markdown(f"<div class='lg-status'>{text}</div>", unsafe_allow_html=True)


# --------------------------------------------------------------------------
# Tab 1: Overview
# --------------------------------------------------------------------------
def summary_tiles(alerts):
    s = q.summarize(alerts)
    tiles = [("kpi_total", "Total alerts", s["total"], None),
             ("kpi_attackers", "Distinct attackers", s["distinct_attackers"],
              "Counted by IP address, or by MAC address for attacks seen only on the "
              "local network. Attacks that use only fake addresses (MAC flood, "
              "distributed SYN flood) have no known attacker.")]
    tiles += [(f"kpi_{sev}", SEVERITY_LABELS[sev], s["per_severity"][sev], None)
              for sev in q.SEVERITY_ORDER]
    for col, (key, label, value, help_text) in zip(st.columns(5), tiles):
        with col.container(key=key):
            st.metric(label, value, help=help_text)


def layer_cards(alerts):
    """One coloured card per layer, with that layer's 3 attacks inside."""
    s = q.summarize(alerts)
    for col, layer in zip(st.columns(4), q.LAYER_ORDER):
        total = sum(s["per_attack"][a] for a in q.attacks_in(layer))
        with col.container(key=f"layer_{slug(layer)}"):
            st.markdown(f"""<div class="lg-layer-head">
                <span class="lg-layer-name" style="color:{LAYER_COLOURS[layer]}">
                {LAYER_ICONS[layer]} {layer}</span>
                <span class="lg-layer-total">{total} alert{'' if total == 1 else 's'}</span></div>
                <div class="lg-layer-blurb">{LAYER_BLURBS[layer]}</div>""",
                        unsafe_allow_html=True)
            for attack in q.attacks_in(layer):
                st.metric(q.ATTACK_TITLES[attack], s["per_attack"][attack])


def alert_card(alert) -> str:
    """One alert as a small coloured card. All database text goes through esc()."""
    colour = SEVERITY_COLOURS.get(alert["severity"], "#0a2947")
    repeats = f" · repeated {alert['repeat_count']}×" if alert["repeat_count"] > 1 else ""
    return f"""<div class="lg-card" style="border-left-color:{colour}">
        <div class="lg-card-top">
            <span class="lg-card-title">{esc(q.ATTACK_TITLES.get(alert['attack'], alert['attack']))}
            {layer_chip(alert['layer'])}</span>
            <span class="lg-muted">{charts.local_time(alert['timestamp']):%H:%M:%S}
            · {esc(SEVERITY_LABELS.get(alert['severity'], alert['severity']))}</span></div>
        <div class="lg-card-text">{esc(alert['explanation'])}</div>
        <div class="lg-card-meta">Attacker <b>{esc(alert['attacker'])}</b> → target
            <b>{esc(alert['target'])}</b>{repeats}</div></div>"""


def overview_tab(alerts):
    summary_tiles(alerts)
    section("Alerts by network layer")
    layer_cards(alerts)
    left, right = st.columns([3, 2], gap="large")
    with left:
        section("Alerts per attack")
        st.altair_chart(charts.attacks_bar_chart(alerts), width="stretch")
    with right:
        section("How serious?")
        st.altair_chart(charts.severity_donut(alerts), width="stretch")
    if alerts:
        section("Latest alerts")
        newest = list(reversed(alerts))[:LATEST_CARDS]
        st.markdown("".join(alert_card(a) for a in newest), unsafe_allow_html=True)


# --------------------------------------------------------------------------
# Tab 2: Timeline
# --------------------------------------------------------------------------
def timeline_tab(alerts):
    section("When did each attack happen?")
    st.caption("Each dot is an alert; the line behind it shows how long the attack kept "
               "going. Hover over a dot for details.")
    st.altair_chart(charts.timeline_chart(alerts), width="stretch")


# --------------------------------------------------------------------------
# Tab 3: Alerts (with filters)
# --------------------------------------------------------------------------
def keep_together(text: str) -> str:
    """Non-breaking spaces stop a short label from wrapping onto several lines."""
    return text.replace(" ", " ")


def alerts_tab(db_path, run_id):
    section("All alerts, newest first")
    c1, c2 = st.columns(2)
    layers = c1.pills("Layer", q.LAYER_ORDER, selection_mode="multi", key="f_layer",
                      format_func=lambda l: f"{LAYER_ICONS[l]} {l}")
    severities = c2.pills("Severity", q.SEVERITY_ORDER, selection_mode="multi", key="f_sev",
                          format_func=lambda s: SEVERITY_LABELS[s])
    c3, c4 = st.columns(2)
    attacks = c3.multiselect("Attack", q.ATTACK_ORDER, key="f_attack",
                             format_func=lambda a: q.ATTACK_TITLES[a], placeholder="All attacks")
    source = c4.text_input("Attacker", key="f_source", placeholder="🔍 part of an IP or MAC address")
    alerts = q.load_alerts(db_path, run_id=run_id, layers=layers, attacks=attacks,
                           severities=severities, source=source.strip())
    newest_first = list(reversed(alerts))[:MAX_TABLE_ROWS]
    rows = [{"Time": f"{charts.local_time(a['timestamp']):%H:%M:%S}",
             "Severity": keep_together(SEVERITY_LABELS.get(a["severity"], a["severity"])),
             "Attack": keep_together(q.ATTACK_TITLES[a["attack"]]),
             "Layer": keep_together(a["layer"]),
             "Attacker": a["attacker"],
             "Target": a["target"],
             "What happened": a["explanation"],
             "Repeats": a["repeat_count"]} for a in newest_first]
    shown = (f"newest {MAX_TABLE_ROWS} of {len(alerts)}" if len(alerts) > MAX_TABLE_ROWS
             else str(len(alerts)))
    st.caption(f"Showing {shown} alert(s). \"Repeats\" = the same alert seen again, "
               "grouped into one line.")
    if rows:
        # st.table wraps long text, so "What happened" is always fully visible
        styled = pd.DataFrame(rows).style.set_properties(subset=["What happened"],
                                                        **{"min-width": "320px"})
        st.table(styled, hide_index=True, border="horizontal")


# --------------------------------------------------------------------------
# Tab 4: Attackers
# --------------------------------------------------------------------------
def attacker_card(t) -> str:
    colour = SEVERITY_COLOURS[t["worst_severity"]]
    chips = "".join(f"<span class='lg-chip' style='background:{LAYER_COLOURS[q.LAYER_OF[a]]}'>"
                    f"{esc(q.ATTACK_TITLES[a])}</span>" for a in t["attacks"])
    active = (f"{charts.local_time(t['first_seen']):%H:%M:%S} – "
              f"{charts.local_time(t['last_seen']):%H:%M:%S}")
    return f"""<div class="lg-card" style="border-left-color:{colour}">
        <div class="lg-card-top"><span class="lg-card-title">{esc(t['attacker'])}</span>
            <span><span class="lg-big" style="color:{colour}">{t['alerts']}</span>
            <span class="lg-muted"> alert{'' if t['alerts'] == 1 else 's'}</span></span></div>
        <div>{chips}</div>
        <div class="lg-card-meta">Worst: {esc(SEVERITY_LABELS[t['worst_severity']])}
            · active {active}</div></div>"""


def attackers_tab(alerts):
    section("Who is attacking?")
    st.caption("The sources with the most alerts. Coloured labels show which attacks each "
               "one carried out.")
    top = q.top_attackers(alerts)
    for col, half in zip(st.columns(2), (top[0::2], top[1::2])):
        col.markdown("".join(attacker_card(t) for t in half), unsafe_allow_html=True)


# --------------------------------------------------------------------------
# Tab 5: Attack guide
# --------------------------------------------------------------------------
def guide_tab():
    section("The twelve attacks, in plain language")
    st.caption("Three attacks for each network layer, and the moment LayerGuard raises "
               "an alert for each one.")
    config = load_config()
    for layer in q.LAYER_ORDER:
        with st.container(key=f"guide_{slug(layer)}"):
            st.markdown(f"<span class='lg-layer-name' style='color:{LAYER_COLOURS[layer]}'>"
                        f"{LAYER_ICONS[layer]} {layer} layer</span>"
                        f"<div class='lg-layer-blurb'>{LAYER_BLURBS[layer]}</div>",
                        unsafe_allow_html=True)
            for col, attack in zip(st.columns(3), q.attacks_in(layer)):
                what, rule = ATTACK_INFO[attack]
                col.markdown(f"""<div class="lg-card" style="border-left-color:{LAYER_COLOURS[layer]}">
                    <div class="lg-guide-title">{q.ATTACK_TITLES[attack]}</div>
                    <div class="lg-guide-text">{esc(what)}</div>
                    <div class="lg-guide-rule">🚨 Alert when {esc(rule(config))}</div></div>""",
                             unsafe_allow_html=True)


# --------------------------------------------------------------------------
# Page
# --------------------------------------------------------------------------
def render(db_path):
    """Everything below the banner. Re-run on the refresh timer."""
    run = q.latest_run(db_path)          # re-read each time: a new run may have started
    run_id = run["run_id"] if run else None
    alerts = q.load_alerts(db_path, run_id=run_id)
    status_line(run)
    overview, timeline, table, attackers, guide = st.tabs(TABS, key="tab", on_change="rerun")
    # Only the open tab is drawn, which keeps each refresh quick.
    if overview.open:
        with overview:
            overview_tab(alerts)
    if timeline.open:
        with timeline:
            timeline_tab(alerts)
    if table.open:
        with table:
            alerts_tab(db_path, run_id)
    if attackers.open:
        with attackers:
            attackers_tab(alerts)
    if guide.open:
        with guide:
            guide_tab()


def main():
    st.set_page_config(page_title="LayerGuard", page_icon="🛡️", layout="wide")
    st.markdown(PAGE_CSS, unsafe_allow_html=True)
    db_path = database_path()
    st.session_state["db_path"] = short(db_path)   # which file is read (checked by the tests)
    left, right = st.columns([7, 1], vertical_alignment="bottom")
    with left:
        banner()
    with right:
        run_every = refresh_settings()
    st.fragment(run_every=run_every)(render)(db_path)


main()
