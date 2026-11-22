"""Sliding windows forget old events, so memory doesn't grow forever."""
from layerguard.tracker import HalfOpenTracker, SlidingWindow


def test_sliding_window_counts_only_recent_events():
    w = SlidingWindow(10)
    for t in range(0, 20):           # one event per second for 20 s
        w.add("k", t, value=t % 3)
    assert w.count("k", now=19) == 10        # only t = 10..19 are inside the window
    assert w.distinct_values("k", now=19) == [1, 2, 0]   # first-seen order


def test_sliding_window_cleanup_removes_idle_keys():
    w = SlidingWindow(5)
    w.add("old", 0)
    w.add("new", 100)
    w.cleanup(now=100)
    assert len(w) == 1 and w.count("new", 100) == 1


def test_half_open_tracker():
    h = HalfOpenTracker(5)
    target = ("10.0.0.1", 80)
    h.syn_seen(target, ("1.1.1.1", 1000), 0)
    h.syn_seen(target, ("1.1.1.1", 1000), 1)      # re-sent SYN: same connection
    h.syn_seen(target, ("2.2.2.2", 2000), 1)
    assert h.count(target, 1) == 2
    h.handshake_done(target, ("2.2.2.2", 2000))    # final ACK arrived
    assert h.count(target, 1) == 1
    assert h.count(target, 10) == 0                # older than 5 s: forgotten
    h.cleanup(10)
    assert len(h) == 0
