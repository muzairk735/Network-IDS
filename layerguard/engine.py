"""The rule engine: the heart of LayerGuard.

For every packet:
  1. give it to each detector
  2. pass any alerts through the anti-spam throttle
  3. hand NEW alerts to every "sink" (an output: terminal, database, ...),
     and tell the sinks when an existing alert got bigger (more repeats,
     a higher peak value)
  4. every `cleanup_interval_seconds` of packet time, tell the detectors
     to forget old data
  5. about once per second of real (wall-clock) time, ask the sinks to
     "flush", i.e. save their pending updates. This is what lets the
     dashboard show growing numbers while a replay or live capture runs.
"""
import time

from .alerts import AlertThrottle
from .detectors import build_detectors

FLUSH_EVERY_SECONDS = 1.0   # how often (real time) sinks save pending updates


class Sink:
    """Base class for outputs. Each method does nothing unless a sink overrides it."""

    def alert_raised(self, alert):
        """Called once for each NEW alert."""

    def alert_updated(self, alert):
        """Called when a repeat changed an existing alert (count, peak, severity)."""

    def flush(self):
        """Called about once per second: save anything that is still pending."""

    def finished(self, alerts):
        """Called once at the end with all alerts (their numbers are final)."""


class Engine:
    def __init__(self, config: dict, sinks=()):
        self.detectors = build_detectors(config)
        self.throttle = AlertThrottle(config["alerts"]["repeat_suppress_seconds"])
        self.cleanup_interval = config["tracker"]["cleanup_interval_seconds"]
        self.sinks = list(sinks)
        self.alerts = []          # every alert reported in this run
        self.packet_count = 0
        self._last_cleanup = None
        self._last_flush = time.monotonic()

    def process(self, packet):
        self.packet_count += 1
        for detector in self.detectors:
            for alert in detector.process(packet):
                if self.throttle.is_new(alert):
                    self.alerts.append(alert)
                    for sink in self.sinks:
                        sink.alert_raised(alert)
                else:
                    earlier = self.throttle.previous(alert)
                    for sink in self.sinks:
                        sink.alert_updated(earlier)
        self._maybe_cleanup(packet.timestamp)
        self._maybe_flush()

    def _maybe_cleanup(self, now: float):
        if self._last_cleanup is None:
            self._last_cleanup = now
        elif now - self._last_cleanup >= self.cleanup_interval:
            for detector in self.detectors:
                detector.cleanup(now)
            self.throttle.cleanup(now)
            self._last_cleanup = now

    def idle(self):
        """Called by live capture about once a second, even when no packets arrive."""
        self._maybe_flush()

    def _maybe_flush(self):
        if time.monotonic() - self._last_flush >= FLUSH_EVERY_SECONDS:
            for sink in self.sinks:
                sink.flush()
            self._last_flush = time.monotonic()

    def run(self, packets):
        """Process a whole stream of packets, then finish. Returns all alerts."""
        for packet in packets:
            self.process(packet)
        self.finish()
        return self.alerts

    def finish(self):
        for sink in self.sinks:
            sink.finished(self.alerts)
