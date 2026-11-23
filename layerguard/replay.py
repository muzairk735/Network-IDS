"""Replay mode: play a PCAP back at (roughly) its original speed.

Normal PCAP analysis reads packets as fast as the computer can, so a
5-minute recording is analysed in about 1.5 seconds. For a demo we want the
opposite: packets should arrive at the same pace as when they were recorded,
so alerts pop up on the dashboard one by one, as if the attack were happening
right now.

How it works:
  * We remember the time of the first packet and the real clock time when
    the replay started.
  * Before handing over each packet, we wait until
        (packet time - first packet time) / speed
    seconds have passed on the real clock. With speed=3, a 5-minute recording
    plays in 100 seconds.
  * Each packet's timestamp is shifted so the recording "starts now". The
    shift is the same whole number of seconds for every packet, so the gaps
    between packets do not change at all, and the detectors make exactly the
    same decisions as in normal PCAP analysis. (The gaps are NOT divided by
    the speed: the rules' time windows still see the original timing.)
"""
import time

from .packet_reader import read_pcap


def replay_packets(packets, speed: float = 1.0, *, clock=time.monotonic, sleep=time.sleep,
                   now=time.time):
    """Yield the given PacketInfo records at their original pace (divided by `speed`).

    `clock`, `sleep` and `now` can be replaced by fake versions in tests.
    """
    if speed <= 0:
        raise ValueError("speed must be greater than 0")
    first_time = start = shift = None
    for packet in packets:
        if first_time is None:
            first_time = packet.timestamp
            start = clock()
            shift = round(now() - first_time)   # whole seconds: keeps every gap exact
        due = start + (packet.timestamp - first_time) / speed
        wait = due - clock()
        if wait > 0:
            sleep(wait)                          # too early: wait for the packet's moment
        # (if we are late because the computer is busy, we just continue at once)
        packet.timestamp += shift
        yield packet


def run_replay(engine, pcap, speed: float):
    """Replay a PCAP file through the engine. Ctrl+C stops early but still saves everything."""
    print(f"Replaying {pcap} at {speed:g}x speed. Timestamps are shifted to \"now\". "
          f"Press Ctrl+C to stop.\n")
    try:
        for packet in replay_packets(read_pcap(pcap), speed):
            engine.process(packet)
    except KeyboardInterrupt:
        print("\nReplay stopped early.")
    engine.finish()
