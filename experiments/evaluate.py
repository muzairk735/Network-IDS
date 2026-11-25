"""Decide Detected / Partial / Missed for every attack, count false alarms, and
write the result tables.

Input : results/raw/*.json (made by run_tools.py) + the ground-truth files.
Output: results/results.csv       one row per (PCAP, configuration, attack entry)
        results/alerts.csv        every alert, with how it was judged
        results/performance.csv   time and memory per (PCAP, configuration)
        results/evaluation.json   everything above in one file (used by make_report.py)

HOW AN ALERT IS JUDGED (the same rules for every tool)
------------------------------------------------------
An alert is compared with the attack entries of its PCAP's ground truth.
"In time" means between 2 s before the attack starts and 30 s after it ends.
  1. CORRECT     same attack type, in time, right target, and it names the
                 right attacker (IP or MAC, on either side of the alert). If the
                 attacker cannot be known (forged sources, MAC flood), the right
                 target is enough.
  2. RELATED     in time and it names the right attacker, but it is labelled
                 as a different attack (or not labelled at all, e.g. a generic
                 ET rule we could not map).            -> the attack is "Partial"
  3. WRONG-BLAME same attack type, in time, right target, wrong attacker.
                                                       -> the attack is "Partial"
  4. FALSE ALARM matches no attack entry at all.
An attack entry is DETECTED if at least one CORRECT alert exists, else
PARTIAL if a RELATED or WRONG-BLAME alert exists, else MISSED.

Suricata alerts get their attack type from:
  * our rules: metadata lg_attack (layerguard_equivalent.rules)
  * ET Open rules: experiments/suricata/et_signature_map.json (written by hand
    from each signature's message; signatures not listed there have no type).
"""
import csv
import ipaddress
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

BEFORE, AFTER = 2.0, 30.0
ET_MAP_FILE = common.SURICATA_DIR / "et_signature_map.json"


def load_et_map():
    if not ET_MAP_FILE.exists():
        return {}
    data = common.load_json(ET_MAP_FILE)
    return {int(sid): info for sid, info in data.get("signatures", {}).items()}


# ---------------------------------------------------------------------------
# helpers about addresses
# ---------------------------------------------------------------------------
def target_ip(target):
    """'192.168.1.10:80' -> '192.168.1.10'; '10.10.0.0/24' stays; other text -> None."""
    if not target:
        return None
    if target.count(":") == 1 and "/" not in target:
        target = target.split(":")[0]
    try:
        ipaddress.ip_network(target, strict=False)
        return target
    except ValueError:
        return None


def same_place(a, b):
    """True if two addresses / networks overlap ('10.10.0.5' vs '10.10.0.0/24')."""
    if not a or not b:
        return False
    try:
        na, nb = ipaddress.ip_network(a, strict=False), ipaddress.ip_network(b, strict=False)
    except ValueError:
        return False
    return na.overlaps(nb)


def in_time(alert, entry):
    if entry.get("start") is None:
        return True
    return entry["start"] - BEFORE <= alert["time"] <= entry["end"] + AFTER


def names_attacker(alert, entry):
    """The alert mentions the attacker. Either side counts, because some
    Suricata rules fire on the server's ANSWER (e.g. "401 Unauthorized"),
    where the attacker is the destination."""
    if entry.get("attacker_ip") and entry["attacker_ip"] in (alert.get("src_ip"), alert.get("dst")):
        return True
    if entry.get("attacker_mac") and alert.get("src_mac") == entry["attacker_mac"]:
        return True
    return False


def attacker_known(entry):
    return bool(entry.get("attacker_ip") or entry.get("attacker_mac"))


def hits_target(alert, entry):
    t = target_ip(entry.get("target"))
    if t is None:            # e.g. "switch MAC table": no address to compare
        return True
    return same_place(alert.get("dst"), t) or same_place(alert.get("src_ip"), t)


def category_ok(alert, entry):
    cat = alert.get("category")
    return cat == entry["attack"] or cat in entry.get("also_acceptable", [])


# ---------------------------------------------------------------------------
# judging
# ---------------------------------------------------------------------------
def judge_alert(alert, entries):
    """Return (verdict, index of the entry it belongs to or None)."""
    for i, e in enumerate(entries):          # 1. CORRECT
        if category_ok(alert, e) and in_time(alert, e) and hits_target(alert, e):
            if not attacker_known(e) or names_attacker(alert, e):
                return "correct", i
    for i, e in enumerate(entries):          # 2. RELATED (right attacker, other label)
        if in_time(alert, e) and attacker_known(e) and names_attacker(alert, e):
            return "related", i
    for i, e in enumerate(entries):          # 2b. RELATED for unknown attackers: hits the target,
        if (not attacker_known(e) and in_time(alert, e) and   # but only if no attacker is named
                alert.get("category") is None and hits_target(alert, e)):
            return "related", i
    for i, e in enumerate(entries):          # 3. WRONG-BLAME
        if category_ok(alert, e) and in_time(alert, e) and hits_target(alert, e):
            return "wrong_blame", i
    return "false_alarm", None


def short_sig(alert):
    if alert.get("sid"):
        return f"[{alert['sid']}] {alert['signature']}"
    return f"{alert['category']} ({alert['signature'].split(':')[0]})"


def evaluate_record(record, truth_entries, et_map):
    for a in record["alerts"]:
        if a.get("sid") and a.get("category") is None and a["sid"] in et_map:
            a["category"] = et_map[a["sid"]].get("lg_attack")
    verdicts = [judge_alert(a, truth_entries) for a in record["alerts"]]
    per_entry = []
    for i, e in enumerate(truth_entries):
        mine = [(a, v) for a, (v, idx) in zip(record["alerts"], verdicts) if idx == i]
        kinds = {v for _, v in mine}
        outcome = ("Detected" if "correct" in kinds else
                   "Partial" if kinds & {"related", "wrong_blame"} else "Missed")
        reason_parts = []
        for kind in ("correct", "wrong_blame", "related"):
            sigs = sorted({short_sig(a) for a, v in mine if v == kind})
            if sigs:
                label = {"correct": "correct", "wrong_blame": "WRONG attacker named",
                         "related": "related alert"}[kind]
                blame = ""
                if kind == "wrong_blame":
                    blamed = sorted({a.get("src_ip") or a.get("src_mac") or "unknown"
                                     for a, v in mine if v == kind})
                    blame = f" (blames {', '.join(blamed)})"
                reason_parts.append(f"{label}: {'; '.join(sigs[:3])}"
                                    f"{' ...' if len(sigs) > 3 else ''}{blame}")
        per_entry.append({"index": i, "attack": e["attack"], "layer": e.get("layer"),
                          "description": e.get("description"), "evasion": e.get("evasion"),
                          "outcome": outcome, "reason": " | ".join(reason_parts) or "no alert",
                          "alerts": len(mine)})
    false_alarms = [a for a, (v, _) in zip(record["alerts"], verdicts) if v == "false_alarm"]
    return per_entry, verdicts, false_alarms


def combine(outcomes):
    """Several entries of the same attack in one PCAP (e.g. ARP spoof = 2 lies)."""
    if all(o == "Detected" for o in outcomes):
        return "Detected"
    if all(o == "Missed" for o in outcomes):
        return "Missed"
    return "Partial"


def main():
    et_map = load_et_map()
    sets = common.all_sets()
    truth_by_key = {(s, p.name): t for s, items in sets.items() for _, p, t in items}
    labelled = {(s, p.name): (t or {}).get("labelled", True)
                for s, items in sets.items() for _, p, t in items}
    rows, alert_rows, perf_rows, out = [], [], [], []
    for raw_file in sorted(common.RAW.glob("*.json")):
        record = json.loads(raw_file.read_text())
        key = (record["set"], record["pcap"])
        truth = truth_by_key.get(key) or {"attacks": []}
        entries = truth.get("attacks", [])
        per_entry, verdicts, false_alarms = evaluate_record(record, entries, et_map)
        by_attack = defaultdict(list)
        for pe in per_entry:
            by_attack[pe["attack"]].append(pe)
        for attack, pes in by_attack.items():
            rows.append({"set": record["set"], "pcap": record["pcap"], "config": record["config"],
                         "attack": attack, "layer": pes[0]["layer"],
                         "evasion": pes[0]["evasion"] or "",
                         "outcome": combine([p["outcome"] for p in pes]),
                         "entries": len(pes),
                         "reason": " || ".join(p["reason"] for p in pes)})
        for a, (v, idx) in zip(record["alerts"], verdicts):
            if not labelled.get(key, True) and v == "false_alarm":
                v = "unverified"          # unlabelled public capture: inspected by hand
            alert_rows.append({"set": record["set"], "pcap": record["pcap"],
                               "config": record["config"], "time": a["time"], "verdict": v,
                               "category": a.get("category") or "", "sid": a.get("sid") or "",
                               "signature": a.get("signature"), "src": a.get("src_ip") or a.get("src_mac") or "",
                               "dst": a.get("dst") or "", "severity": a.get("severity")})
        perf_rows.append({"set": record["set"], "pcap": record["pcap"], "config": record["config"],
                          "packets": record.get("packets"), "repeat": record["repeat"],
                          "median_wall_s": record["median_wall_s"],
                          "min_wall_s": min(r["wall_s"] for r in record["runs"]),
                          "max_wall_s": max(r["wall_s"] for r in record["runs"]),
                          "median_max_rss_mb": round(record["median_max_rss_kb"] / 1024, 1),
                          "exit_ok": record["all_exit_codes_zero"],
                          "alerts": len(record["alerts"]),
                          "false_alarms": len(false_alarms) if labelled.get(key, True) else "",
                          "unverified_alerts": "" if labelled.get(key, True) else len(false_alarms)})
        out.append({"set": record["set"], "pcap": record["pcap"], "config": record["config"],
                    "per_entry": per_entry, "false_alarms": false_alarms,
                    "labelled": labelled.get(key, True),
                    "suricata_stats": record.get("suricata_stats", {}),
                    "alerts_total": len(record["alerts"])})

    common.RESULTS.mkdir(exist_ok=True)
    write_csv(common.RESULTS / "results.csv", rows)
    write_csv(common.RESULTS / "alerts.csv", alert_rows)
    write_csv(common.RESULTS / "performance.csv", perf_rows)
    (common.RESULTS / "evaluation.json").write_text(json.dumps(out, indent=1))
    print(f"wrote results.csv ({len(rows)} rows), alerts.csv ({len(alert_rows)}), "
          f"performance.csv ({len(perf_rows)}), evaluation.json")


def write_csv(path, rows):
    if not rows:
        path.write_text("")
        return
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
