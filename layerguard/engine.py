"""The rule engine: the heart of LayerGuard.

For every packet:
  1. give it to each detector
  2. pass any alerts through the anti-spam throttle
  3. hand NEW alerts to every "sink" (an output: terminal, database, and
     later maybe a web dashboard)
  4. every `cleanup_interval_seconds`, tell the detectors to forget old data

A sink is any object with two methods:
    alert_raised(alert)   - called once for each new alert
    finished(alerts)      - called once at the end with all alerts
                            (their repeat counts are final by then)
"""
from .alerts import AlertThrottle
from .detectors import build_detectors


class Engine:
    def __init__(self, config: dict, sinks=()):
        self.detectors = build_detectors(config)
        self.throttle = AlertThrottle(config["alerts"]["repeat_suppress_seconds"])
        self.cleanup_interval = config["tracker"]["cleanup_interval_seconds"]
        self.sinks = list(sinks)
        self.alerts = []          # every alert reported in this run
        self.packet_count = 0
        self._last_cleanup = None

    def process(self, packet):
        self.packet_count += 1
        for detector in self.detectors:
            for alert in detector.process(packet):
                if self.throttle.is_new(alert):
                    self.alerts.append(alert)
                    for sink in self.sinks:
                        sink.alert_raised(alert)
        self._maybe_cleanup(packet.timestamp)

    def _maybe_cleanup(self, now: float):
        if self._last_cleanup is None:
            self._last_cleanup = now
        elif now - self._last_cleanup >= self.cleanup_interval:
            for detector in self.detectors:
                detector.cleanup(now)
            self.throttle.cleanup(now)
            self._last_cleanup = now

    def run(self, packets):
        """Process a whole stream of packets, then finish. Returns all alerts."""
        for packet in packets:
            self.process(packet)
        self.finish()
        return self.alerts

    def finish(self):
        for sink in self.sinks:
            sink.finished(self.alerts)
