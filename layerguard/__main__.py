"""Command line for LayerGuard.

    python -m layerguard --pcap data/pcaps/mixed.pcap      analyse a recording
    sudo .venv/bin/python -m layerguard --live eth0        watch an interface live
    python -m layerguard --help                            all options
"""
import argparse
import sys
from pathlib import Path

from .config import ConfigError, load_config
from .engine import Engine
from .output import TerminalPrinter
from .packet_reader import capture_live, read_pcap
from .storage import AlertStore


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m layerguard",
        description="LayerGuard: a layer-aware, rule-based network intrusion detection system.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", metavar="FILE", help="analyse a PCAP recording")
    source.add_argument("--live", metavar="INTERFACE",
                        help="capture live from a network interface, e.g. eth0 (needs sudo)")
    parser.add_argument("--config", metavar="FILE", help="rules file (default: config/rules.yaml)")
    parser.add_argument("--db", metavar="FILE", default="data/alerts.db",
                        help="SQLite database for alerts (default: data/alerts.db)")
    parser.add_argument("--reset-db", action="store_true",
                        help="delete all previously saved alerts before starting")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as error:
        print(f"Config error: {error}", file=sys.stderr)
        return 2

    if args.pcap and not Path(args.pcap).exists():
        print(f"PCAP file not found: {args.pcap}\n"
              f"Tip: create the test recordings with:  python -m pcapgen", file=sys.stderr)
        return 2

    input_source = f"pcap:{Path(args.pcap).name}" if args.pcap else f"live:{args.live}"
    store = AlertStore(args.db, input_source, reset=args.reset_db)
    engine = Engine(config, sinks=[TerminalPrinter(), store])
    names = ", ".join(f"{d.attack} ({d.layer})" for d in engine.detectors)
    print(f"LayerGuard: detectors on: {names}")

    if args.pcap:
        print(f"Reading {args.pcap} ...\n")
        engine.run(read_pcap(args.pcap))
    else:
        print(f"Capturing live on {args.live}. Press Ctrl+C to stop.\n")
        try:
            capture_live(args.live, engine.process)
        except PermissionError:
            print("Permission denied: live capture needs administrator rights. Run:\n"
                  f"  sudo .venv/bin/python -m layerguard --live {args.live}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            pass
        except OSError as error:   # e.g. the interface name does not exist
            print(f"Could not capture on '{args.live}': {error}", file=sys.stderr)
            return 1
        print("\nStopped.")
        engine.finish()

    print(f"Processed {engine.packet_count} packets. Alerts saved to {args.db}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
