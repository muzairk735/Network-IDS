"""Web attack detector (Layer 7, Application): CONTENT matching.

All other detectors COUNT things (ports, pings, attempts...). This one READS
the request itself and looks for known attack text, like an antivirus
looking for known virus "signatures":

  SQL injection: the attacker types database commands into a form or URL,
      e.g.  /product?id=1' OR 1=1--   so the database query
      "SELECT * FROM products WHERE id='1' OR 1=1--'" returns EVERY row.
  XSS (cross-site scripting): the attacker slips JavaScript into a page,
      e.g.  /search?q=<script>alert(1)</script>, which then runs in other
      visitors' browsers.

Before comparing, the request is "normalised" so simple disguises don't work:
  * URL-decoded: browsers write ' as %27 and spaces as + or %20
  * lower-cased: "UNION SELECT" and "union select" are the same to a database
  * runs of spaces squeezed into one space

Rule: any HTTP request to one of `http_ports` that contains one of the
`patterns` from rules.yaml. Requests from the same source to the same server
within `window_seconds` are grouped into one alert that lists every pattern seen.

Limitation: only plain HTTP can be read. HTTPS is encrypted (see the docs).
"""
import re
from urllib.parse import unquote_plus

from ..layers import WEB_ATTACK
from ..tracker import SlidingWindow
from .base import Detector


# How each pattern group from rules.yaml is named in alert texts
ATTACK_NAMES = {"sql_injection": "SQL injection", "xss": "cross-site scripting"}


def normalise(text: str) -> str:
    """URL-decode, lower-case, and squeeze spaces: 'id=1%27+OR++1%3D1' -> "id=1' or 1=1"."""
    return re.sub(r"\s+", " ", unquote_plus(text).lower())


class WebAttackDetector(Detector):
    attack = WEB_ATTACK

    def __init__(self, settings):
        super().__init__(settings)
        self.ports = set(settings["http_ports"])
        self.window_seconds = settings["window_seconds"]
        self.high_requests = settings["high_severity_requests"]
        # [(category, pattern)], e.g. ("sql_injection", "union select")
        self.patterns = [(category, pattern.lower())
                         for category, patterns in settings["patterns"].items()
                         for pattern in patterns]
        self.matches = SlidingWindow(self.window_seconds)   # key: (src, target), value: pattern

    def find_patterns(self, request: str) -> list[tuple[str, str]]:
        text = normalise(request)
        return [(category, pattern) for category, pattern in self.patterns if pattern in text]

    def process(self, packet):
        if not packet.http_request or packet.dst_port not in self.ports:
            return []
        found = self.find_patterns(packet.http_request)
        if not found:
            return []
        target = f"{packet.dst_ip}:{packet.dst_port}"
        key = (packet.src_ip, target)
        for category, pattern in found:
            self.matches.add(key, packet.timestamp, (category, pattern))
        seen = self.matches.distinct_values(key, packet.timestamp)
        requests = len({t for t, _ in self.matches.events(key, packet.timestamp)})
        kinds = ", ".join(dict.fromkeys(ATTACK_NAMES.get(c, c) for c, _ in seen))
        return [self.make_alert(
            packet, severity="high" if requests >= self.high_requests else "medium",
            source_ip=packet.src_ip, source_mac=packet.src_mac, target=target, count=requests,
            rule=f"web_attack.patterns: HTTP request contains a known attack pattern "
                 f"(first match: {found[0][1]!r})",
            explanation=f"{packet.src_ip} sent {requests} web "
                        f"{'request' if requests == 1 else 'requests'} to {target} "
                        f"with hidden attack code ({kinds}), trying to break into the "
                        f"website or its database.")]

    def cleanup(self, now):
        self.matches.cleanup(now)
