"""Generate all synthetic PCAP files and the ground-truth answer key.

Usage:   python -m pcapgen                 (writes into data/)
         python -m pcapgen --out some/dir  (writes somewhere else, used by tests)
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from . import attacks
from .normal import add_normal_traffic
from .traffic import Traffic

# A fixed, made-up start time so every run produces identical files.
T0 = datetime(2026, 11, 2, 9, 0, 0, tzinfo=timezone.utc).timestamp()


# When each attack starts in mixed.pcap (seconds after the recording starts).
# Ordered by layer, Data Link first, so the dashboard timeline climbs up the stack.
MIXED_TIMELINE = [
    (attacks.arp_spoof, 20),               # Data Link (30 s)
    (attacks.mac_flood, 60),               # Data Link (10 s)
    (attacks.arp_scan, 80),                # Data Link (3 s)
    (attacks.ping_sweep, 100),             # Network (5 s)
    (attacks.icmp_flood, 120),             # Network (5 s)
    (attacks.smurf, 140),                  # Network (10 s)
    (attacks.port_scan, 165),              # Transport (5 s)
    (attacks.syn_flood, 185),              # Transport (5 s)
    (attacks.syn_flood_distributed, 205),  # Transport (5 s)
    (attacks.stealth_scan, 225),           # Transport (5 s, also a port scan)
    (attacks.brute_force, 250),            # Application (SSH 60 s + web logins 50 s)
    (attacks.dns_tunnel, 325),             # Application (60 s)
    (attacks.web_attack, 395),             # Application (15 s)
]


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def build_all(out_dir: Path) -> dict:
    """Write every PCAP into out_dir/pcaps/ and return the ground truth."""
    pcap_dir = out_dir / "pcaps"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    a = attacks
    plans = {
        # file name:                 (seed, background seconds, [(attack function, start offset)])
        "normal.pcap":                (1, 300, []),
        # Data Link
        "arp_spoof.pcap":             (2, 90, [(a.arp_spoof, 15)]),
        "mac_flood.pcap":             (7, 90, [(a.mac_flood, 15)]),
        "arp_scan.pcap":              (8, 90, [(a.arp_scan, 15)]),
        # Network
        "ping_sweep.pcap":            (9, 90, [(a.ping_sweep, 15)]),
        "icmp_flood.pcap":            (10, 90, [(a.icmp_flood, 15)]),
        "smurf.pcap":                 (11, 90, [(a.smurf, 15)]),
        # Transport
        "port_scan.pcap":             (3, 90, [(a.port_scan, 15)]),
        "syn_flood.pcap":             (4, 90, [(a.syn_flood, 15)]),
        "syn_flood_distributed.pcap": (12, 90, [(a.syn_flood_distributed, 15)]),
        "stealth_scan.pcap":          (13, 90, [(a.stealth_scan, 15)]),
        # Application
        "brute_force.pcap":           (5, 90, [(a.brute_force, 15)]),
        "dns_tunnel.pcap":            (14, 90, [(a.dns_tunnel, 15)]),
        "web_attack.pcap":            (15, 90, [(a.web_attack, 15)]),
        # all 12 attacks, one after the other, inside 7 minutes of normal traffic
        "mixed.pcap":                 (6, 420, MIXED_TIMELINE),
    }
    ground_truth = {}
    for name, (seed, seconds, attack_plan) in plans.items():
        tr = Traffic(seed)
        add_normal_traffic(tr, T0, seconds)
        entries = []
        for attack_fn, offset in attack_plan:
            entries.extend(attack_fn(tr, T0 + offset))
        for e in entries:
            e["start_iso"], e["end_iso"] = iso(e["start"]), iso(e["end"])
        count = tr.save(pcap_dir / name)
        ground_truth[name] = {"packets": count, "attacks": entries}
        print(f"  wrote {pcap_dir / name}  ({count} packets, {len(entries)} attack entries)")
    with open(out_dir / "ground_truth.json", "w") as f:
        json.dump(ground_truth, f, indent=2)
    print(f"  wrote {out_dir / 'ground_truth.json'}")
    return ground_truth


def main():
    parser = argparse.ArgumentParser(description="Generate LayerGuard's synthetic PCAP files.")
    parser.add_argument("--out", default="data", help="output folder (default: data)")
    args = parser.parse_args()
    print("Generating synthetic PCAPs (fake traffic, never sent on a network)...")
    build_all(Path(args.out))


if __name__ == "__main__":
    main()
