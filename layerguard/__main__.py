"""Command line for LayerGuard.

    python -m layerguard --pcap data/pcaps/mixed.pcap      analyse a recording (fast)
    python -m layerguard --replay data/pcaps/mixed.pcap --speed 3
                                                           play a recording in "real time"
    sudo .venv/bin/python -m layerguard --live lo          watch an interface live
    python -m layerguard --help                            all options
"""
import argparse
import sys
from pathlib import Path

from .config import ConfigError, load_config
from .engine import Engine
from .output import TerminalPrinter
from .packet_reader import capture_live, read_pcap
from .paths import DB_PATH, in_project, short
from .replay import run_replay
from .storage import AlertStore, DatabaseNotWritable


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m layerguard",
        description="LayerGuard: a layer-aware, rule-based network intrusion detection system.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", metavar="FILE", help="analyse a PCAP recording as fast as possible")
    source.add_argument("--replay", metavar="FILE",
                        help="play a PCAP back at its original pace (for live dashboard demos)")
    source.add_argument("--live", metavar="INTERFACE",
                        help="capture live from a network interface, e.g. eth0 (needs sudo)")
    parser.add_argument("--speed", type=float, default=1.0, metavar="X",
                        help="replay speed-up factor, e.g. 3 = three times faster (default: 1)")
    parser.add_argument("--config", metavar="FILE", help="rules file (default: config/rules.yaml)")
    parser.add_argument("--db", metavar="FILE", default=str(DB_PATH),
                        help="SQLite database for alerts (default: data/alerts.db inside the "
                             "project, the file the dashboard reads). Only change it for "
                             "experiments; relative paths are taken from the project folder.")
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

    pcap = args.pcap or args.replay
    if pcap and not Path(pcap).exists():
        print(f"PCAP file not found: {pcap}\n"
              f"Tip: create the test recordings with:  python -m pcapgen", file=sys.stderr)
        return 2
    if args.speed <= 0:
        print("--speed must be greater than 0", file=sys.stderr)
        return 2

    if args.pcap:
        input_source = f"pcap:{Path(args.pcap).name}"
    elif args.replay:
        input_source = f"replay:{Path(args.replay).name} @{args.speed:g}x"
    else:
        input_source = f"live:{args.live}"
    db_path = in_project(args.db)
    try:
        store = AlertStore(db_path, input_source, reset=args.reset_db)
    except DatabaseNotWritable as error:
        print(error, file=sys.stderr)
        return 1
    engine = Engine(config, sinks=[TerminalPrinter(), store])
    names = ", ".join(f"{d.attack} ({d.layer})" for d in engine.detectors)
    print(f"LayerGuard: detectors on: {names}")
    print(f"Saving alerts to: {db_path}  (the dashboard reads {short(DB_PATH)})")

    if args.pcap:
        print(f"Reading {args.pcap} ...\n")
        engine.run(read_pcap(args.pcap))
    elif args.replay:
        run_replay(engine, args.replay, args.speed)
    else:
        print(f"Capturing live on {args.live}. Press Ctrl+C to stop.\n")
        try:
            capture_live(args.live, engine.process, on_idle=engine.idle)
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

    print(f"Processed {engine.packet_count} packets. Alerts saved to {db_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
