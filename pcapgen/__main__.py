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


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def build_all(out_dir: Path) -> dict:
    """Write every PCAP into out_dir/pcaps/ and return the ground truth."""
    pcap_dir = out_dir / "pcaps"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    plans = {
        # file name:      (seed, background seconds, [(attack function, start offset)])
        "normal.pcap":      (1, 300, []),
        "arp_spoof.pcap":   (2, 90, [(attacks.arp_spoof, 15)]),
        "port_scan.pcap":   (3, 90, [(attacks.port_scan, 15)]),
        "syn_flood.pcap":   (4, 90, [(attacks.syn_flood, 15)]),
        "brute_force.pcap": (5, 90, [(attacks.brute_force, 15)]),
        "mixed.pcap":       (6, 300, [(attacks.arp_spoof, 40), (attacks.port_scan, 100),
                                      (attacks.syn_flood, 150), (attacks.brute_force, 200)]),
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
