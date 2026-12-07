"""Reading alerts for the dashboard.

The dashboard never detects anything itself: LayerGuard's engine writes
alerts into SQLite, and these functions only READ them back and count them.
The database is opened read-only, so the dashboard can never change alerts.

Everything here is plain Python (no Streamlit, no pandas), so it can be
tested on its own (see tests/test_dashboard_queries.py).
"""
import sqlite3
from collections import Counter
from pathlib import Path

from layerguard import layers as L
from layerguard.layers import ALL_ATTACKS, LAYER_OF, LAYERS

# Display order, bottom of the network stack first (Data Link -> Application),
# 3 attacks per layer
ATTACK_ORDER = ALL_ATTACKS
LAYER_ORDER = LAYERS
ATTACK_TITLES = {
    L.ARP_SPOOF: "ARP spoofing",
    L.MAC_FLOOD: "MAC flooding",
    L.ARP_SCAN: "ARP scan",
    L.PING_SWEEP: "Ping sweep",
    L.ICMP_FLOOD: "ICMP flood",
    L.SMURF: "Smurf attack",
    L.PORT_SCAN: "Port scan",
    L.SYN_FLOOD: "SYN flood",
    L.STEALTH_SCAN: "Stealth scan",
    L.BRUTE_FORCE: "Brute-force login",
    L.DNS_TUNNEL: "DNS tunneling",
    L.WEB_ATTACK: "Web attack",
}


def attacks_in(layer: str) -> list[str]:
    """The 3 attacks of one layer, in display order."""
    return [a for a in ATTACK_ORDER if LAYER_OF[a] == layer]
SEVERITY_ORDER = ["high", "medium", "low"]
UNKNOWN_SOURCE = "unknown (spoofed?)"


def _connect(db_path):
    """Open the database read-only. Returns None if there is nothing to read yet."""
    path = Path(db_path)
    if not path.exists():
        return None
    db = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    table = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'")
    if table.fetchone() is None:
        db.close()
        return None
    return db


def list_runs(db_path) -> list[dict]:
    """Every analysis run in the database, newest first."""
    db = _connect(db_path)
    if db is None:
        return []
    rows = db.execute("""SELECT run_id, input_source, COUNT(*) AS alerts
                         FROM alerts GROUP BY run_id, input_source
                         ORDER BY run_id DESC""").fetchall()
    db.close()
    return [dict(r) for r in rows]


def load_alerts(db_path, run_id=None, layers=None, attacks=None, severities=None,
                source=None) -> list[dict]:
    """Alerts matching the filters, oldest first. A filter left as None/empty means "all".

    `source` matches part of the attacker's IP or MAC, e.g. "192.168.1.7".
    """
    db = _connect(db_path)
    if db is None:
        return []
    conditions, params = [], []
    if run_id:
        conditions.append("run_id = ?")
        params.append(run_id)
    for column, wanted in (("attack", attacks), ("severity", severities)):
        if wanted:
            conditions.append(f"{column} IN ({', '.join('?' for _ in wanted)})")
            params.extend(wanted)
    if source:
        conditions.append("(source_ip LIKE ? OR source_mac LIKE ?)")
        params.extend([f"%{source}%", f"%{source}%"])
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    rows = db.execute(f"SELECT * FROM alerts {where} ORDER BY timestamp, id", params).fetchall()
    db.close()
    alerts = [dict(r) for r in rows]
    for alert in alerts:
        alert["attacker"] = attacker_of(alert)
        # The layer always follows from the attack, so alerts saved by older
        # versions (which wrote the layer name differently) show today's name.
        alert["layer"] = LAYER_OF.get(alert["attack"], alert["layer"])
    if layers:
        alerts = [a for a in alerts if a["layer"] in layers]
    return alerts


def latest_run(db_path) -> dict | None:
    """The newest analysis run (its run_id and input_source), or None if there is none."""
    runs = list_runs(db_path)
    return runs[0] if runs else None


def attacker_of(alert: dict) -> str:
    """One name per attacker: the IP if known, else the MAC (ARP attacks are seen by MAC)."""
    return alert.get("source_ip") or alert.get("source_mac") or UNKNOWN_SOURCE


def summarize(alerts: list[dict]) -> dict:
    """Numbers for the summary tiles at the top of the dashboard."""
    per_attack = Counter(a["attack"] for a in alerts)
    per_severity = Counter(a["severity"] for a in alerts)
    attackers = {a["attacker"] for a in alerts} - {UNKNOWN_SOURCE}
    return {
        "total": len(alerts),
        "per_attack": {attack: per_attack.get(attack, 0) for attack in ATTACK_ORDER},
        "per_severity": {sev: per_severity.get(sev, 0) for sev in SEVERITY_ORDER},
        "distinct_attackers": len(attackers),
    }


def counts_by_layer(alerts: list[dict]) -> list[dict]:
    """One row per network layer (all 4, even if zero), in stack order (Data Link first)."""
    per_layer = Counter(a["layer"] for a in alerts)
    return [{"layer": layer, "alerts": per_layer.get(layer, 0)} for layer in LAYER_ORDER]


def counts_by_attack(alerts: list[dict]) -> list[dict]:
    """One row per attack (all 12, even if zero), grouped by layer, Data Link first."""
    per_attack = Counter(a["attack"] for a in alerts)
    return [{"layer": LAYER_OF[attack], "attack": ATTACK_TITLES[attack],
             "alerts": per_attack.get(attack, 0)} for attack in ATTACK_ORDER]


def top_attackers(alerts: list[dict], limit: int = 10) -> list[dict]:
    """Attackers with the most alerts first (ties: worst severity, then earliest)."""
    groups = {}
    for a in alerts:
        g = groups.setdefault(a["attacker"], {
            "attacker": a["attacker"], "alerts": 0, "attacks": [], "layers": [],
            "worst_severity": "low", "first_seen": a["timestamp"], "last_seen": a["timestamp"]})
        g["alerts"] += 1
        if a["attack"] not in g["attacks"]:
            g["attacks"].append(a["attack"])
        if a["layer"] not in g["layers"]:
            g["layers"].append(a["layer"])
        if SEVERITY_ORDER.index(a["severity"]) < SEVERITY_ORDER.index(g["worst_severity"]):
            g["worst_severity"] = a["severity"]
        g["first_seen"] = min(g["first_seen"], a["timestamp"])
        g["last_seen"] = max(g["last_seen"], a["last_seen"] or a["timestamp"])
    ranked = sorted(groups.values(), key=lambda g: (
        -g["alerts"], SEVERITY_ORDER.index(g["worst_severity"]), g["first_seen"]))
    return ranked[:limit]
