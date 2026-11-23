"""The Alert record and the anti-spam "throttle".

An Alert is what LayerGuard produces when a rule fires. Once an attack is
detected, its rule usually keeps firing on every following attack packet
(a SYN flood fires on all 1500 SYNs!). The AlertThrottle makes sure only
the FIRST alert is reported; identical repeats within
`repeat_suppress_seconds` are just counted on that first alert.
"Identical" means: same attack, same attacker, same target.
"""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


@dataclass
class Alert:
    timestamp: float          # packet time when the rule first fired
    attack: str               # e.g. "port_scan" (see layers.py)
    layer: str                # e.g. "L3/L4 Network/Transport"
    severity: str             # "low", "medium" or "high"
    rule: str                 # which rule fired, with its configured thresholds
    target: str               # victim IP, or IP:port
    explanation: str          # one plain-English sentence
    count: int = 0            # the measured number that broke the threshold
                              # (ports tried, half-open connections, attempts, MACs)
    source_ip: str | None = None
    source_mac: str | None = None
    repeat_count: int = 0     # how many identical alerts were suppressed after this one
    last_seen: float | None = None  # packet time of the latest identical alert
    id: int | None = None     # row id once saved in the database

    @property
    def time_iso(self) -> str:
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat()

    @property
    def source(self) -> str:
        """Human-readable attacker: IP, MAC, or both."""
        parts = [p for p in (self.source_ip, self.source_mac) if p]
        return " / ".join(parts) if parts else "unknown"

    @property
    def key(self) -> tuple:
        """What makes two alerts 'the same' for anti-spam purposes."""
        return (self.attack, self.source_ip or self.source_mac, self.target)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["time_iso"] = self.time_iso
        return data


class AlertThrottle:
    def __init__(self, suppress_seconds: float):
        self.suppress_seconds = suppress_seconds
        self._latest = {}   # alert key -> the Alert that was last reported

    def is_new(self, alert: Alert) -> bool:
        """True if this alert should be reported, False if it is a repeat.

        A repeat updates the earlier alert instead: its repeat counter goes
        up, and if the repeat measured a bigger number (e.g. "tried 1000
        ports" instead of "tried 16") we keep that bigger measurement, so the
        saved alert shows the attack at its peak.
        """
        previous = self._latest.get(alert.key)
        if previous and alert.timestamp - previous.timestamp < self.suppress_seconds:
            previous.repeat_count += 1
            previous.last_seen = alert.timestamp
            if alert.count > previous.count:
                previous.count = alert.count
                previous.explanation = alert.explanation
                previous.severity = alert.severity
            return False
        self._latest[alert.key] = alert
        return True

    def previous(self, alert: Alert) -> Alert | None:
        """The earlier, reported alert that `alert` is a repeat of."""
        return self._latest.get(alert.key)

    def cleanup(self, now: float):
        for key in list(self._latest):
            if now - self._latest[key].timestamp >= self.suppress_seconds:
                del self._latest[key]
