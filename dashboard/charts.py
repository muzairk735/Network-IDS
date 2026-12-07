"""The dashboard's charts (Altair, which Streamlit draws for us).

Every chart takes the list of alerts from dashboard/queries.py and colours
things the same way: one colour per layer, one colour per severity.
"""
from datetime import datetime

import altair as alt
import pandas as pd

from dashboard import queries as q
from dashboard.style import GRID, INK, LAYER_COLOURS, MUTED, SEVERITY_COLOURS

LAYER_SCALE = alt.Scale(domain=q.LAYER_ORDER, range=[LAYER_COLOURS[l] for l in q.LAYER_ORDER])
LEGEND = alt.Legend(orient="top", title=None, labelFontSize=12, symbolType="circle",
                    symbolSize=120, labelColor=INK)
TZ_NAME = datetime.now().astimezone().strftime("%Z")
# Application at the top, Data Link at the bottom, like a drawing of the network stack
ROWS_TOP_DOWN = [q.ATTACK_TITLES[a] for a in reversed(q.ATTACK_ORDER)]


def local_time(ts: float) -> datetime:
    """Unix time -> this computer's local time (naive, so charts show it as-is)."""
    return datetime.fromtimestamp(ts)


def attacks_bar_chart(alerts):
    """One bar per attack (all 12, even with zero alerts), coloured by layer."""
    data = pd.DataFrame(q.counts_by_attack(alerts))
    y = alt.Y("attack:N", sort=ROWS_TOP_DOWN, title=None,
              axis=alt.Axis(labelFontSize=13, labelColor=INK, ticks=False, domain=False,
                            labelPadding=10, labelLimit=200))
    bars = alt.Chart(data).mark_bar(cornerRadiusEnd=6, height=20).encode(
        x=alt.X("alerts:Q", title=None, axis=alt.Axis(tickMinStep=1, format="d",
                                                      gridColor=GRID, labelColor=MUTED)),
        y=y,
        color=alt.Color("layer:N", scale=LAYER_SCALE, legend=LEGEND),
        tooltip=[alt.Tooltip("attack:N", title="Attack"), alt.Tooltip("layer:N", title="Layer"),
                 alt.Tooltip("alerts:Q", title="Alerts")])
    labels = alt.Chart(data).mark_text(align="left", dx=6, fontSize=13, fontWeight="bold",
                                       color=INK).encode(x="alerts:Q", y=y, text="alerts:Q")
    return (bars + labels).properties(height=alt.Step(30)).configure_view(stroke=None)


def severity_donut(alerts):
    """A ring showing how many alerts are high, medium and low."""
    s = q.summarize(alerts)
    names = {"high": "High", "medium": "Medium", "low": "Low"}
    data = pd.DataFrame([{"severity": names[sev], "alerts": s["per_severity"][sev]}
                         for sev in q.SEVERITY_ORDER])
    scale = alt.Scale(domain=[names[s] for s in q.SEVERITY_ORDER],
                      range=[SEVERITY_COLOURS[s] for s in q.SEVERITY_ORDER])
    ring = alt.Chart(data).mark_arc(innerRadius=70, outerRadius=115, cornerRadius=6,
                                    padAngle=0.02).encode(
        theta=alt.Theta("alerts:Q", stack=True),
        color=alt.Color("severity:N", scale=scale, legend=LEGEND,
                        sort=[names[s] for s in q.SEVERITY_ORDER]),
        tooltip=[alt.Tooltip("severity:N", title="Severity"),
                 alt.Tooltip("alerts:Q", title="Alerts")])
    middle = alt.Chart(pd.DataFrame([{"text": str(s["total"])}])).mark_text(
        fontSize=34, fontWeight="bold", color=INK).encode(text="text:N")
    return (ring + middle).properties(height=300).configure_view(stroke=None)


def timeline_chart(alerts):
    """One row per attack; a dot for each alert and a line while it kept repeating."""
    columns = ["Layer", "Attack", "Start", "End", "Attacker", "Target", "Severity",
               "Repeats", "What happened"]
    rows = [{"Layer": a["layer"], "Attack": q.ATTACK_TITLES[a["attack"]],
             "Start": local_time(a["timestamp"]),
             "End": local_time(a["last_seen"] or a["timestamp"]),
             "Attacker": a["attacker"], "Target": a["target"],
             "Severity": a["severity"].capitalize(),
             "Repeats": a["repeat_count"], "What happened": a["explanation"]} for a in alerts]
    data = pd.DataFrame(rows, columns=columns)
    data["Start"] = pd.to_datetime(data["Start"])
    data["End"] = pd.to_datetime(data["End"])
    y = alt.Y("Attack:N", sort=ROWS_TOP_DOWN, scale=alt.Scale(domain=ROWS_TOP_DOWN), title=None,
              axis=alt.Axis(labelFontSize=12, labelColor=INK, ticks=False, domain=False,
                            labelLimit=200, labelPadding=8))
    x = alt.X("Start:T", title=f"Time ({TZ_NAME})",
              axis=alt.Axis(format="%H:%M:%S", gridColor=GRID, labelColor=MUTED,
                            titleColor=MUTED))
    colour = alt.Color("Layer:N", scale=LAYER_SCALE, legend=LEGEND)
    tooltip = ["Attack", "Layer", alt.Tooltip("Start:T", format="%H:%M:%S", title="First alert"),
               alt.Tooltip("End:T", format="%H:%M:%S", title="Last repeat"),
               "Attacker", "Target", "Severity", "Repeats", "What happened"]
    spans = alt.Chart(data).mark_rule(strokeWidth=5, strokeCap="round", opacity=0.55).encode(
        x=x, x2="End:T", y=y, color=colour, tooltip=tooltip)
    dots = alt.Chart(data).mark_circle(size=180, opacity=1, stroke="white", strokeWidth=2).encode(
        x=x, y=y, color=colour, tooltip=tooltip)
    return (spans + dots).properties(height=440).configure_view(stroke=None)
