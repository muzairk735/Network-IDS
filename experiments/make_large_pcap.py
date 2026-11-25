"""Build one LARGE PCAP for the speed test: N copies of mixed.pcap, one after
the other, each copy shifted in time so the recording is one long timeline.

Why: Suricata needs a few seconds just to start (it loads and compiles tens of
thousands of rules). On a small PCAP that start-up time hides the real packet
processing speed. A file with ~260,000 packets gives a fairer comparison.

The packets are copied byte-for-byte (only the timestamps change), so this is
fast and uses little memory.

Usage:  python experiments/make_large_pcap.py            (10 copies, default)
        python experiments/make_large_pcap.py --copies 20
Output: data/pcaps/large/mixed_x10.pcap and data/ground_truth_large.json
"""
import argparse
import json
from pathlib import Path

from scapy.utils import PcapWriter, RawPcapReader

PROJECT = Path(__file__).resolve().parent.parent
SOURCE = PROJECT / "data" / "pcaps" / "mixed.pcap"
GAP_SECONDS = 600          # each copy starts 10 minutes after the previous one
                           # (mixed.pcap lasts 7 minutes, so copies never overlap)


def build(copies: int) -> Path:
    out_dir = PROJECT / "data" / "pcaps" / "large"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"mixed_x{copies}.pcap"
    truth_all = json.loads((PROJECT / "data" / "ground_truth.json").read_text())
    mixed_truth = truth_all["mixed.pcap"]["attacks"]

    writer = PcapWriter(str(out_path), linktype=1, sync=False)   # 1 = Ethernet
    writer.write_header(None)   # write_packet() below does NOT write the file header itself
    total = 0
    entries = []
    for k in range(copies):
        shift = k * GAP_SECONDS
        with RawPcapReader(str(SOURCE)) as reader:
            for data, meta in reader:
                ts = meta.sec + meta.usec / 1e6 + shift
                writer.write_packet(data, sec=int(ts), usec=round((ts % 1) * 1e6))
                total += 1
        for e in mixed_truth:
            shifted = dict(e)
            shifted["start"] = e["start"] + shift
            shifted["end"] = e["end"] + shift
            shifted["copy"] = k + 1
            entries.append(shifted)
    writer.close()
    truth = {out_path.name: {"packets": total, "copies": copies, "attacks": entries}}
    (PROJECT / "data" / "ground_truth_large.json").write_text(json.dumps(truth, indent=2))
    print(f"wrote {out_path} ({total} packets, {len(entries)} attack entries)")
    return out_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--copies", type=int, default=10)
    build(parser.parse_args().copies)
