"""Behaviour tracking: the IDS's short-term memory.

Two small tools are used by the detectors:

SlidingWindow
    For each key (for example "source 192.168.1.70 -> target 192.168.1.10")
    it remembers events that happened in the last `window_seconds`.
    Older events are thrown away, so the memory never grows forever.

HalfOpenTracker
    Remembers TCP handshakes that were started (a SYN was seen) but not yet
    finished (no final ACK seen). Used by the SYN flood detector.

All times come from packet timestamps, not the computer's clock, so a PCAP
gives the same result no matter how fast it is analysed.
"""
from collections import Counter, deque


class SlidingWindow:
    def __init__(self, window_seconds: float):
        self.window = window_seconds
        self._events = {}   # key -> deque of (timestamp, value), oldest on the left

    def add(self, key, timestamp: float, value=None):
        events = self._events.setdefault(key, deque())
        events.append((timestamp, value))
        self._drop_old(events, timestamp)

    def _drop_old(self, events: deque, now: float):
        # Events are added in time order, so the oldest are always at the left.
        while events and events[0][0] <= now - self.window:
            events.popleft()

    def events(self, key, now: float) -> list:
        """All (timestamp, value) pairs for `key` within the window."""
        events = self._events.get(key)
        if not events:
            return []
        self._drop_old(events, now)
        return list(events)

    def count(self, key, now: float) -> int:
        """How many events happened for `key` in the window."""
        return len(self.events(key, now))

    def distinct_values(self, key, now: float) -> list:
        """The different values seen for `key` in the window, in first-seen order."""
        return list(dict.fromkeys(value for _, value in self.events(key, now)))

    def first_time(self, key, now: float):
        events = self.events(key, now)
        return events[0][0] if events else None

    def cleanup(self, now: float):
        """Forget keys that have had no events within the window."""
        for key in list(self._events):
            self._drop_old(self._events[key], now)
            if not self._events[key]:
                del self._events[key]

    def __len__(self):
        return len(self._events)   # number of keys currently remembered


class HalfOpenTracker:
    def __init__(self, window_seconds: float):
        self.window = window_seconds
        # target (ip, port) -> {connection (client ip, client port): time of SYN}
        # Python dicts keep insertion order, so the oldest SYN is always first.
        self._pending = {}

    def syn_seen(self, target, connection, timestamp: float):
        # setdefault: a re-sent SYN for the same connection is not counted twice
        self._pending.setdefault(target, {}).setdefault(connection, timestamp)

    def handshake_done(self, target, connection):
        """The client sent its final ACK (or someone sent RST): no longer half-open."""
        pending = self._pending.get(target)
        if pending:
            pending.pop(connection, None)

    def _drop_old(self, pending: dict, now: float):
        while pending:
            connection, ts = next(iter(pending.items()))
            if ts > now - self.window:
                break
            del pending[connection]

    def count(self, target, now: float) -> int:
        pending = self._pending.get(target)
        if not pending:
            return 0
        self._drop_old(pending, now)
        return len(pending)

    def sources(self, target) -> Counter:
        """How many half-open connections each client IP has to `target`."""
        return Counter(client_ip for client_ip, _ in self._pending.get(target, {}))

    def cleanup(self, now: float):
        for target in list(self._pending):
            self._drop_old(self._pending[target], now)
            if not self._pending[target]:
                del self._pending[target]

    def __len__(self):
        return len(self._pending)
