"""Run LayerGuard and Suricata on the experiment PCAPs and save what happened.

For every (configuration, PCAP) pair this script:
  1. runs the tool under `/usr/bin/time -v`, which measures wall-clock time and
     the maximum resident memory ("max RSS": the most RAM the process used),
  2. repeats that `--repeat` times (timings vary a little between runs),
  3. reads the alerts and converts them to ONE common format,
  4. writes everything to results/raw/<set>__<pcap>__<config>.json

Suricata gets one extra, untimed run in single-thread mode, and its alerts are taken
from that run. Reason: in its normal mode Suricata spreads the packets of a file over
many threads, so "more than N in W seconds" rules see them in a slightly different
order each time and the number of alerts changes from run to run. With one thread the
alerts are the same every time. The timings still come from the normal mode.

Nothing here decides "detected" or "missed"; that is evaluate.py's job.

Usage:
  python experiments/run_tools.py                       # all sets, all configs
  python experiments/run_tools.py --sets main --repeat 5
  python experiments/run_tools.py --configs layerguard --sets evasion
  python experiments/run_tools.py --repeat 0            # keep the saved timings, only redo the alerts
"""
import argparse
import json
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


# ---------------------------------------------------------------------------
# reading /usr/bin/time -v output
# ---------------------------------------------------------------------------
def parse_time_v(text: str) -> dict:
    wall = re.search(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): (\S+)", text)
    rss = re.search(r"Maximum resident set size \(kbytes\): (\d+)", text)
    user = re.search(r"User time \(seconds\): ([\d.]+)", text)
    system = re.search(r"System time \(seconds\): ([\d.]+)", text)
    seconds = None
    if wall:
        parts = [float(p) for p in wall.group(1).split(":")]
        seconds = sum(p * 60 ** i for i, p in enumerate(reversed(parts)))
    return {"wall_s": seconds, "max_rss_kb": int(rss.group(1)) if rss else None,
            "user_s": float(user.group(1)) if user else None,
            "sys_s": float(system.group(1)) if system else None}


# ---------------------------------------------------------------------------
# alerts -> common format
# ---------------------------------------------------------------------------
def split_target(target: str):
    """LayerGuard targets look like '192.168.1.10', '192.168.1.10:80',
    '10.10.0.0/24' or 'switch MAC table'. Return (ip_or_network, port)."""
    if target and target.count(":") == 1 and "/" not in target:
        ip, port = target.split(":")
        return ip, int(port) if port.isdigit() else None
    return target, None


def layerguard_alerts(out_dir: Path) -> list:
    db = sqlite3.connect(str(out_dir / "alerts.db"))
    db.row_factory = sqlite3.Row
    rows = [dict(r) for r in db.execute("SELECT * FROM alerts ORDER BY timestamp")]
    db.close()
    alerts = []
    for r in rows:
        dst, dport = split_target(r["target"])
        alerts.append({
            "time": r["timestamp"], "category": r["attack"], "layer": r["layer"],
            "src_ip": r["source_ip"], "src_mac": r["source_mac"],
            "dst": dst, "dst_port": dport, "severity": r["severity"],
            "signature": r["rule"], "sid": None, "count": r["count"],
            "repeat_count": r["repeat_count"], "explanation": r["explanation"]})
    return alerts


def suricata_alerts(out_dir: Path) -> list:
    alerts = []
    eve = out_dir / "eve.json"
    if not eve.exists():
        return alerts
    with open(eve) as f:
        for line in f:
            event = json.loads(line)
            if event.get("event_type") != "alert":
                continue
            a = event["alert"]
            meta = a.get("metadata") or {}
            category = (meta.get("lg_attack") or [None])[0]
            alerts.append({
                "time": parse_eve_time(event["timestamp"]), "category": category,
                "layer": (meta.get("lg_layer") or [None])[0],
                "src_ip": event.get("src_ip"), "src_mac": None,
                "dst": event.get("dest_ip"), "dst_port": event.get("dest_port"),
                "src_port": event.get("src_port"), "proto": event.get("proto"),
                "severity": a.get("severity"), "signature": a.get("signature"),
                "sid": a.get("signature_id"), "gid": a.get("gid"),
                "rev": a.get("rev"), "classtype": a.get("category")})
    return alerts


def parse_eve_time(text: str) -> float:
    """EVE timestamps look like 2026-11-02T09:00:15.000000+0000."""
    from datetime import datetime
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def suricata_stats(out_dir: Path) -> dict:
    """A few counters from Suricata's last stats record (packets seen, decoder
    and defrag numbers), useful to explain results."""
    eve = out_dir / "eve.json"
    last = None
    if eve.exists():
        with open(eve) as f:
            for line in f:
                if '"event_type":"stats"' in line:
                    last = json.loads(line)
    if not last:
        return {}
    s = last["stats"]
    keep = {}
    for path in ("decoder.pkts", "decoder.ipv4", "decoder.tcp", "decoder.udp", "decoder.arp",
                 "decoder.icmpv4", "defrag.ipv4.fragments", "defrag.ipv4.reassembled",
                 "detect.alert", "flow.total", "tcp.reassembly_gap", "tcp.segment_from_pool",
                 "app_layer.flow.http", "app_layer.flow.dns_udp"):
        node = s
        for part in path.split("."):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        if node != {}:
            keep[path] = node
    return keep


# ---------------------------------------------------------------------------
# one run
# ---------------------------------------------------------------------------
def run_once(config: str, pcap: Path, out_dir: Path, single_thread: bool = False) -> dict:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    timing_file = out_dir / "time.txt"
    cmd = [str(common.TIME), "-v", "-o", str(timing_file)] + common.command_for(
        config, pcap, out_dir, single_thread)
    started = time.time()
    with open(out_dir / "stdout.txt", "w") as out, open(out_dir / "stderr.txt", "w") as err:
        proc = subprocess.run(cmd, stdout=out, stderr=err, cwd=common.PROJECT)
    result = parse_time_v(timing_file.read_text()) if timing_file.exists() else {}
    result["exit_code"] = proc.returncode
    result["python_measured_s"] = time.time() - started
    return result


def run_pair(set_name, pcap: Path, truth, config: str, repeat: int) -> dict:
    out_dir = common.RUNS / set_name / pcap.name / config
    raw_file = common.RAW / f"{set_name}__{pcap.name}__{config}.json"
    if repeat:
        runs = [run_once(config, pcap, out_dir) for _ in range(repeat)]
    else:                                    # --repeat 0: keep the timings measured earlier
        runs = json.loads(raw_file.read_text())["runs"]
    if not repeat or config != "layerguard":
        alert_run = run_once(config, pcap, out_dir, single_thread=True)
    else:
        alert_run = runs[-1]
    alerts = (layerguard_alerts(out_dir) if config == "layerguard" else suricata_alerts(out_dir))
    walls = [r["wall_s"] for r in runs if r.get("wall_s") is not None]
    rss = [r["max_rss_kb"] for r in runs if r.get("max_rss_kb") is not None]
    record = {
        "set": set_name, "pcap": pcap.name, "config": config,
        "packets": (truth or {}).get("packets"),
        "runs": runs, "repeat": len(runs),
        "median_wall_s": statistics.median(walls) if walls else None,
        "median_max_rss_kb": statistics.median(rss) if rss else None,
        "all_exit_codes_zero": all(r["exit_code"] == 0 for r in runs + [alert_run]),
        "alerts": alerts,
        "suricata_stats": suricata_stats(out_dir) if config != "layerguard" else {},
        "stderr_tail": (out_dir / "stderr.txt").read_text()[-2000:],
    }
    common.RAW.mkdir(parents=True, exist_ok=True)
    raw_file.write_text(json.dumps(record, indent=1))
    return record


def main():
    parser = argparse.ArgumentParser(description="Run all tools on the experiment PCAPs.")
    parser.add_argument("--sets", nargs="+", default=["main", "evasion", "external", "large"])
    parser.add_argument("--configs", nargs="+", default=common.CONFIGS)
    parser.add_argument("--repeat", type=int, default=1, help="timed runs per pair (median); 0 = keep saved timings, only redo alerts")
    parser.add_argument("--only", nargs="*", help="only these PCAP file names")
    args = parser.parse_args()
    sets = common.all_sets()
    for set_name in args.sets:
        for _, pcap, truth in sets[set_name]:
            if args.only and pcap.name not in args.only:
                continue
            if not pcap.exists():
                print(f"MISSING {pcap} (generate it first)", flush=True)
                continue
            for config in args.configs:
                r = run_pair(set_name, pcap, truth, config, args.repeat)
                status = "ok" if r["all_exit_codes_zero"] else "EXIT CODE != 0"
                print(f"{set_name:8} {pcap.name:34} {config:17} {len(r['alerts']):5} alerts  "
                      f"median {r['median_wall_s']:.2f} s  {r['median_max_rss_kb'] / 1024:.0f} MB  "
                      f"{status}", flush=True)


if __name__ == "__main__":
    main()
