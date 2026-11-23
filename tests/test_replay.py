"""Replay mode: same alerts as normal analysis, delivered at the original pace."""
import pytest

from layerguard.engine import Engine
from layerguard.layers import ALL_ATTACKS
from layerguard.packet_reader import PacketInfo, read_pcap
from layerguard.replay import replay_packets


class FakeClock:
    """Pretend clock: sleep() just moves time forward instantly, so tests are fast."""

    def __init__(self):
        self.t = 0.0

    def clock(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def comparable(alert, shift=0):
    return (alert.attack, alert.source_ip, alert.source_mac, alert.target, alert.severity,
            alert.count, alert.repeat_count, alert.explanation,
            alert.timestamp - shift, alert.last_seen - shift)


def test_replay_gives_the_same_alerts_as_pcap_analysis(generated, config, analyse):
    pcap_dir, ground_truth = generated
    fake = FakeClock()
    now = 2_000_000_000.4                     # a fixed "now" so the shift is known
    replayed = Engine(config).run(replay_packets(read_pcap(pcap_dir / "mixed.pcap"), speed=3,
                                                 clock=fake.clock, sleep=fake.sleep,
                                                 now=lambda: now))
    first_time = next(read_pcap(pcap_dir / "mixed.pcap")).timestamp
    shift = round(now - first_time)
    normal = analyse("mixed.pcap")
    assert len(replayed) == len(normal) == len(ground_truth["mixed.pcap"]["attacks"]) == 16
    assert [comparable(a, shift) for a in replayed] == [comparable(a) for a in normal]
    assert {a.attack for a in replayed} == set(ALL_ATTACKS)       # all 12 in the replay too
    # the 420-second recording took 140 (fake) seconds at 3x speed
    assert fake.t == pytest.approx(420 / 3, abs=1)


def test_replay_waits_between_packets():
    fake = FakeClock()
    packets = [PacketInfo(timestamp=t) for t in (100.0, 101.0, 103.0, 103.5)]
    seen_at = [fake.clock() for _ in replay_packets(packets, speed=2, clock=fake.clock,
                                                    sleep=fake.sleep, now=lambda: 5000.0)]
    assert seen_at == pytest.approx([0.0, 0.5, 1.5, 1.75])   # original gaps divided by 2


def test_replay_shifts_time_to_now_without_changing_gaps():
    fake = FakeClock()
    packets = [PacketInfo(timestamp=t) for t in (1_793_610_000.25, 1_793_610_007.75)]
    out = list(replay_packets(packets, speed=1000, clock=fake.clock, sleep=fake.sleep,
                              now=lambda: 1_795_000_000.0))
    assert abs(out[0].timestamp - 1_795_000_000.0) <= 0.5     # starts "now"
    assert out[1].timestamp - out[0].timestamp == 7.5          # gap is exactly unchanged


def test_replay_rejects_bad_speed():
    with pytest.raises(ValueError):
        list(replay_packets([PacketInfo(timestamp=1.0)], speed=0))
