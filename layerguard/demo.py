"""One-command demo:  ./demo.sh   (or:  python -m layerguard.demo)

What it does, in order:
  1. makes sure the dashboard's port (8501) is free
  2. generates the synthetic PCAPs if they are missing
  3. clears old alerts from the database
  4. starts the Streamlit dashboard in the background
  5. waits until the dashboard answers, then prints where to open it
  6. waits 15 seconds (or until you press Enter) so you can open the browser
  7. replays mixed.pcap in "real time" so alerts appear live on the dashboard
  8. keeps the dashboard running until you press Ctrl+C

Everything is local: the traffic is the synthetic mixed.pcap, nothing is sent
on any network, and the dashboard only listens on this computer (localhost).
"""
import argparse
import select
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from .config import load_config
from .engine import Engine
from .output import TerminalPrinter
from .paths import DB_PATH
from .replay import run_replay
from .storage import AlertStore, DatabaseNotWritable, reset_database

ROOT = Path(__file__).resolve().parent.parent
MIXED_SECONDS = 420   # length of mixed.pcap (7 minutes, all 12 attacks; see pcapgen)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog="./demo.sh", description="LayerGuard live demo.")
    parser.add_argument("--speed", type=float, default=4.0,
                        help="replay speed-up (default 4: the 7-minute recording takes ~105 s)")
    parser.add_argument("--pcap", default=str(ROOT / "data" / "pcaps" / "mixed.pcap"))
    parser.add_argument("--db", default=str(DB_PATH))
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--wait", type=float, default=15,
                        help="seconds to wait before the replay starts (Enter skips the wait)")
    return parser.parse_args(argv)


def port_in_use(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def dashboard_ready(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://localhost:{port}/_stcore/health", timeout=2) as r:
            return r.read().strip() == b"ok"
    except OSError:
        return False


def start_dashboard(port: int, db: str, log_path: Path):
    """Start `streamlit run dashboard/app.py` as a separate background process."""
    log = open(log_path, "w")
    command = [sys.executable, "-m", "streamlit", "run", "dashboard/app.py",
               "--server.port", str(port), "--", "--db", db]
    # start_new_session: Ctrl+C goes only to this demo script, which then
    # stops the dashboard cleanly itself (see stop_dashboard).
    return subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                            start_new_session=True)


def stop_dashboard(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


def wait_or_enter(seconds: float):
    """Wait `seconds`, but continue immediately if the user presses Enter."""
    if not sys.stdin.isatty():
        time.sleep(seconds)
        return
    ready, _, _ = select.select([sys.stdin], [], [], seconds)
    if ready:
        sys.stdin.readline()


def banner(lines):
    print("=" * 74)
    for line in lines:
        print(" " + line)
    print("=" * 74, flush=True)


def main(argv=None) -> int:
    args = parse_args(argv)
    url = f"http://localhost:{args.port}"

    if port_in_use(args.port):
        print(f"Port {args.port} is already in use: probably a dashboard is still running.\n"
              f"Stop everything left over from earlier demos with:\n"
              f"  ./stop_demo.sh\n"
              f"or run the demo on another port:  ./demo.sh --port 8502", file=sys.stderr)
        return 1

    pcap = Path(args.pcap)
    if not pcap.exists():
        print("Synthetic PCAPs not found, generating them (takes ~15 s)...")
        from pcapgen.__main__ import build_all
        build_all(ROOT / "data")

    print(f"[1/3] Clearing old alerts in {args.db}")
    try:
        reset_database(args.db)
    except DatabaseNotWritable as error:
        print(error, file=sys.stderr)
        return 1

    log_path = ROOT / "data" / "dashboard.log"
    print(f"[2/3] Starting the dashboard (log: {log_path})")
    dashboard = start_dashboard(args.port, args.db, log_path)
    try:
        for _ in range(60):
            if dashboard_ready(args.port):
                break
            if dashboard.poll() is not None:
                print("The dashboard failed to start. Last lines of its log:", file=sys.stderr)
                print(log_path.read_text()[-2000:], file=sys.stderr)
                return 1
            time.sleep(1)
        else:
            print("The dashboard did not answer within 60 s; see", log_path, file=sys.stderr)
            return 1

        replay_seconds = MIXED_SECONDS / args.speed if pcap.name == "mixed.pcap" else None
        banner([
            "LayerGuard demo is running.",
            "",
            f"1. Open the dashboard in your Windows browser:   {url}",
            f"2. The replay of {pcap.name} starts in {args.wait:g} s at {args.speed:g}x speed"
            + (f" (takes about {replay_seconds:.0f} s)." if replay_seconds else "."),
            "   Press Enter to start it right away.",
            "",
            "Stop everything at any time with Ctrl+C.",
        ])
        wait_or_enter(args.wait)

        print(f"[3/3] Replaying {pcap.name}: alerts appear below AND on the dashboard.\n")
        engine = Engine(load_config(), sinks=[
            TerminalPrinter(), AlertStore(args.db, f"replay:{pcap.name} @{args.speed:g}x")])
        run_replay(engine, pcap, args.speed)

        banner([f"Replay finished: {len(engine.alerts)} alerts.",
                f"The dashboard is still running at {url}",
                "Press Ctrl+C to stop it."])
        while dashboard.poll() is None:
            time.sleep(1)
        print("The dashboard stopped by itself; see", log_path)
        return 1
    except KeyboardInterrupt:
        print("\nStopping the dashboard...")
        return 0
    finally:
        stop_dashboard(dashboard)
        print("Demo stopped.")


if __name__ == "__main__":
    sys.exit(main())
