"""LayerGuard live attack demo, loopback ONLY:

    sudo .venv/bin/python -m livedemo            the full demo (about 2 minutes)
    sudo .venv/bin/python -m livedemo --pause 3  shorter pauses between attacks
    .venv/bin/python -m livedemo --dry-run       rehearsal: explains everything and
                                                 checks every packet, sends no raw
                                                 packets (no sudo needed)

Run it while LayerGuard listens on lo (terminal 2) and the dashboard is open
(terminal 1). It performs attacks ONE AT A TIME against 127.0.0.1 / 127.x.x.x,
explains each one first, and says what alert should appear. Attacks that can't
work on loopback are skipped with the reason (they are in the replay demo).

Why sudo: the demo writes some packets by hand (forged senders, unusual TCP
flags, raw pings). Linux only lets the administrator do that.
"""
import argparse
import os
import select
import subprocess
import sys
import time
from dataclasses import dataclass

from . import attacks as A
from .safety import RawSender
from .servers import BusyServer, DnsSink, WebServer

LINE = "=" * 76


@dataclass
class LiveAttack:
    key: str          # the attack name LayerGuard uses
    title: str
    layer: str
    what: str         # what the attack is, in plain English
    doing: str        # what the script does now
    expect: str       # what should appear in LayerGuard's terminal and on the dashboard
    run: object       # function(ctx) -> number of packets / requests sent


LIVE_ATTACKS = [
    # --- L3 Network -------------------------------------------------------------
    LiveAttack("ping_sweep", "Ping sweep", "L3 Network",
               "Pinging many addresses one after the other to find out which computers "
               "are switched on.",
               "Pinging 127.0.0.1 ... 127.0.0.30 once each (30 pings in 2 s). Every "
               "127.x address is this computer, but LayerGuard sees 30 different hosts.",
               "PING_SWEEP (L3 Network): 127.0.0.1 sent pings to 11+ different hosts, "
               "target 127.0.0.0/24.",
               A.run_ping_sweep),
    LiveAttack("icmp_flood", "ICMP flood", "L3 Network",
               "Sending pings as fast as possible so the victim is busy answering them.",
               "500 pings to 127.0.0.1 in 5 s (100 per second; a normal ping sends 1).",
               "ICMP_FLOOD (L3 Network): 127.0.0.1 received more than 50 pings in 5 s.",
               A.run_icmp_flood),
    # --- L4 Transport -----------------------------------------------------------
    LiveAttack("port_scan", "Port scan", "L4 Transport",
               "Knocking on many \"doors\" (ports) to find which services are running.",
               "A connect scan of ports 1-200 on 127.0.0.1 (like nmap -sT).",
               "PORT_SCAN (L4 Transport): 127.0.0.1 tried 16+ different ports on 127.0.0.1.",
               A.run_port_scan),
    LiveAttack("syn_flood", "SYN flood", "L4 Transport",
               "Starting thousands of TCP handshakes and never finishing them.",
               "600 SYNs in 5 s to a helper server on 127.0.0.1:9000 whose waiting queue "
               "is full, so the handshakes really stay half-open.",
               "SYN_FLOOD (L4 Transport): 100+ half-open connections to 127.0.0.1:9000, "
               "source 127.0.0.1.",
               A.run_syn_flood),
    LiveAttack("syn_flood", "DISTRIBUTED SYN flood", "L4 Transport",
               "The same flood, spread over many senders so that no single one looks "
               "dangerous.",
               "600 SYNs in 5 s from 40 forged senders 127.1.0.1 ... 127.1.0.40 "
               "(15 each) to 127.0.0.1:9000.",
               "SYN_FLOOD (L4 Transport) with rule syn_flood.distributed: \"a DISTRIBUTED "
               "flood from 40 different source IPs\"; source \"unknown (spoofed?)\".",
               A.run_distributed_syn_flood),
    LiveAttack("stealth_scan", "Stealth scan", "L4 Transport",
               "A port scan using TCP flag combinations no normal program sends "
               "(NULL = no flags, FIN alone, Xmas = FIN+PSH+URG).",
               "NULL, FIN and Xmas probes to ports 1-20 of 127.0.0.1 (60 packets in 3 s).",
               "STEALTH_SCAN (L4 Transport) naming \"NULL, FIN, Xmas scan\". (These "
               "probes also count as a port scan, but that alert was already raised a "
               "moment ago for 127.0.0.1, so it is just counted as a repeat.)",
               A.run_stealth_scan),
    # --- L7 Application ---------------------------------------------------------
    LiveAttack("brute_force", "Brute-force login", "L7 Application",
               "Guessing passwords over and over against a login page.",
               "15 wrong passwords, 0.3 s apart, posted to the demo login page "
               "http://127.0.0.1:8080/login (it answers 401 Unauthorized).",
               "BRUTE_FORCE (L7 Application): 127.0.0.1 made 11+ failed logins to "
               "127.0.0.1:8080 (http-login-8080).",
               A.run_brute_force),
    LiveAttack("dns_tunnel", "DNS tunneling", "L7 Application",
               "Hiding data inside DNS names to sneak it past firewalls.",
               "120 DNS queries in 12 s with ~85-character random names under "
               "tunnel.example.test, sent to the demo's own DNS sink on 127.0.0.1:53 "
               "(it swallows them; nothing is forwarded to the internet).",
               "DNS_TUNNEL (L7 Application): 127.0.0.1 sent 6+ suspicious DNS names, "
               "target 127.0.0.1.",
               A.run_dns_tunnel),
    LiveAttack("web_attack", "Web attack", "L7 Application",
               "Typing database commands (SQL injection) or JavaScript (XSS) into web "
               "addresses.",
               "5 requests to http://127.0.0.1:8080 containing ' OR 1=1--, UNION SELECT, "
               "<script>, onerror= and javascript:.",
               "WEB_ATTACK (L7 Application) listing the patterns found, target "
               "127.0.0.1:8080.",
               A.run_web_attack),
]

REPLAY_ONLY = [
    ("ARP spoofing", "L2 Data Link",
     "needs other devices on a real local network to lie to; loopback has no neighbours "
     "and no ARP at all."),
    ("MAC flooding", "L2 Data Link",
     "attacks a network SWITCH; on loopback every frame has the MAC 00:00:00:00:00:00 "
     "and there is no switch."),
    ("ARP scan", "L2 Data Link",
     "ARP only exists on real Ethernet/Wi-Fi networks; loopback never uses ARP."),
    ("Smurf attack", "L3 Network",
     "needs a broadcast address and other hosts that reply; loopback has neither."),
]


class Context:
    """What the attacks need: the raw packet sender and dry-run mode."""

    def __init__(self, dry_run: bool):
        self.dry_run = dry_run
        self.sender = RawSender(dry_run=dry_run)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog="python -m livedemo",
                                     description="LayerGuard live attack demo (127.x only).")
    parser.add_argument("--pause", type=float, default=8,
                        help="seconds to wait before each attack (Enter skips the wait)")
    parser.add_argument("--dry-run", action="store_true",
                        help="explain and check everything, but send no raw packets "
                             "(no sudo needed)")
    return parser.parse_args(argv)


def wait_or_enter(seconds: float):
    if seconds <= 0:
        return
    if not sys.stdin.isatty():
        time.sleep(seconds)
        return
    ready, _, _ = select.select([sys.stdin], [], [], seconds)
    if ready:
        sys.stdin.readline()


def layerguard_is_listening() -> bool:
    found = subprocess.run(["pgrep", "-f", r"^[^ ]*python[0-9.]* -m layerguard --live lo"],
                           capture_output=True)
    return found.returncode == 0


def start_servers(dry_run: bool) -> list:
    servers = [WebServer(A.WEB_PORT), BusyServer(A.BUSY_PORT)]
    if not dry_run:                       # binding port 53 needs root
        servers.append(DnsSink(A.DNS_PORT))
    return servers


def main(argv=None) -> int:
    args = parse_args(argv)
    if not args.dry_run and os.geteuid() != 0:
        print("The live demo writes some packets by hand, which needs sudo. Run:\n"
              "  sudo .venv/bin/python -m livedemo\n"
              "or rehearse without sudo (nothing raw is sent):\n"
              "  .venv/bin/python -m livedemo --dry-run", file=sys.stderr)
        return 1

    print(LINE)
    print(" LayerGuard LIVE attack demo: every attack targets THIS computer only")
    print(" (127.0.0.0/8, the loopback range). Each attack is limited to a few seconds.")
    if args.dry_run:
        print(" DRY RUN: raw packets are checked and counted but NOT sent.")
    print(LINE)
    if not args.dry_run and not layerguard_is_listening():
        print("\nWARNING: LayerGuard does not seem to be listening on lo. Start it first,")
        print("in another terminal:  sudo .venv/bin/python -m layerguard --live lo --reset-db\n")

    print("\nSkipped here, shown in the REPLAY demo (./demo.sh) instead:")
    for title, layer, why in REPLAY_ONLY:
        print(f"  - {title} ({layer}): {why}")

    try:
        servers = start_servers(args.dry_run)
    except OSError as error:
        print(f"\nCould not start a helper server on 127.0.0.1: {error}\n"
              f"Is an earlier demo still running? Try ./stop_demo.sh", file=sys.stderr)
        return 1
    ctx = Context(args.dry_run)
    done = []
    try:
        for n, attack in enumerate(LIVE_ATTACKS, start=1):
            print(f"\n{LINE}\n [{n}/{len(LIVE_ATTACKS)}] {attack.title}  ({attack.layer})\n{LINE}")
            print(f" What it is : {attack.what}")
            print(f" What I do  : {attack.doing}")
            print(f" Expect     : {attack.expect}")
            print(f"              On the dashboard it appears within ~3 s (Latest run = live:lo).")
            print(f"\n Starting in {args.pause:g} s (press Enter to start now)...", flush=True)
            wait_or_enter(args.pause)
            started = time.monotonic()
            count = attack.run(ctx)
            done.append(attack.title)
            print(f" Done: sent {count} packets/requests in {time.monotonic() - started:.1f} s.")
    except KeyboardInterrupt:
        print("\nStopped by you (Ctrl+C).")
    finally:
        for server in servers:
            server.stop()
        ctx.sender.close()
        print("\nHelper servers stopped.")

    print(f"\n{LINE}\n Finished {len(done)} of {len(LIVE_ATTACKS)} live attacks: "
          f"{', '.join(done) or 'none'}.")
    print(" Raw packets sent:", ctx.sender.sent, "(dry run: none really sent)" if args.dry_run else "")
    print(" Now press Ctrl+C in the LayerGuard terminal to stop it and see its summary.")
    print(LINE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
