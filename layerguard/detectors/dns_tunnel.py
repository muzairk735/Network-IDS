"""DNS tunneling detector (Layer 7, Application).

Background: DNS turns names into addresses ("www.example.test" -> 10.10.0.5).
Almost every network lets DNS through, even very strict ones. A DNS tunnel
abuses that: a program hides data INSIDE the names it asks for, e.g.

    nbswy3dpeb3w64tmmqqgczdpfzxw2ylu.ojsxg5dsnfxgo3tbnvswy.t.tunnel.example.test
    \\___________ secret data, encoded as letters and digits __/  \\_ attacker's domain _/

and the attacker's DNS server answers with more hidden data. Tools: iodine,
dnscat2. It is used to sneak data out of a company or to control malware.

What we measure (simple numbers, no machine learning):
  * length of the whole name      (normal: mostly under 60 characters)
  * length of the longest label   (a "label" is the part between two dots;
                                   normal labels are short words)
  * a randomness score for long labels (Shannon entropy: how evenly the
    characters are spread, in bits per character; plain words score lower
    than random-looking text). It is only a helper signal: see the docs.
  * how many queries one computer sends (tunnels need MANY queries, because
    each one carries only a few dozen bytes)

Rules (per source computer, within `window_seconds`):
  1. more than `max_suspicious_queries` suspicious names (too long, a too-long
     label, or a long random-looking label), or
  2. more than `max_queries` queries in total.
"""
import math
from collections import Counter

from ..layers import DNS_TUNNEL
from ..tracker import SlidingWindow
from .base import Detector


def label_entropy(label: str) -> float:
    """Shannon entropy in bits per character: sum of -p*log2(p) over the characters.

    "aaaa" -> 0.0 (no surprise at all), "abcd" -> 2.0, random base32 text -> ~4.5
    """
    if not label:
        return 0.0
    counts = Counter(label)
    return -sum(n / len(label) * math.log2(n / len(label)) for n in counts.values())


def base_domain(name: str) -> str:
    """The last two labels: "abc.t.tunnel.example.test" -> "example.test"."""
    return ".".join(name.split(".")[-2:])


class DnsTunnelDetector(Detector):
    attack = DNS_TUNNEL

    def __init__(self, settings):
        super().__init__(settings)
        s = settings
        self.port = s["dns_port"]
        self.window_seconds = s["window_seconds"]
        self.max_name = s["max_name_length"]
        self.max_label = s["max_label_length"]
        self.entropy_min_len = s["entropy_min_label_length"]
        self.max_entropy = s["max_label_entropy"]
        self.max_suspicious = s["max_suspicious_queries"]
        self.max_queries = s["max_queries"]
        self.high_queries = s["high_severity_queries"]
        self.queries = SlidingWindow(self.window_seconds)      # key: source, value: name
        self.suspicious = SlidingWindow(self.window_seconds)   # key: source, value: reason

    def why_suspicious(self, name: str) -> str | None:
        """A short reason if the name looks like hidden data, else None."""
        if len(name) > self.max_name:
            return f"name is {len(name)} characters long"
        longest = max(name.split("."), key=len)
        if len(longest) > self.max_label:
            return f"a label is {len(longest)} characters long"
        if len(longest) >= self.entropy_min_len:
            score = label_entropy(longest)
            if score > self.max_entropy:
                return f"a {len(longest)}-character label looks random (entropy {score:.2f})"
        return None

    def process(self, packet):
        if not packet.dns_query or packet.dst_port != self.port:
            return []
        src, name, now = packet.src_ip, packet.dns_query, packet.timestamp
        self.queries.add(src, now, name)
        reason = self.why_suspicious(name)
        if reason:
            self.suspicious.add(src, now, reason)
        total = self.queries.count(src, now)
        odd = self.suspicious.count(src, now)
        if odd > self.max_suspicious:
            rule = (f"dns_tunnel.suspicious_names: more than {self.max_suspicious} "
                    f"long/random names within {self.window_seconds}s")
            count, finding = odd, f"{odd} suspicious DNS names"
        elif total > self.max_queries:
            rule = (f"dns_tunnel.query_rate: more than {self.max_queries} queries "
                    f"within {self.window_seconds}s")
            count, finding = total, f"{total} DNS queries"
        else:
            return []
        example = name if len(name) <= 70 else name[:67] + "..."
        detail = f" (latest: {reason})" if reason else ""
        return [self.make_alert(
            packet, severity="high" if count >= self.high_queries else "medium",
            source_ip=src, source_mac=packet.src_mac, target=packet.dst_ip, count=count,
            rule=rule,
            explanation=f"{src} sent {finding} in {self.window_seconds} s, e.g. "
                        f"\"{example}\" under {base_domain(name)}{detail}. Data may be "
                        f"hidden in DNS names (DNS tunnel).")]

    def cleanup(self, now):
        self.queries.cleanup(now)
        self.suspicious.cleanup(now)
