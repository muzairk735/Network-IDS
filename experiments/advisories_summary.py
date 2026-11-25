"""Count the published Suricata security advisories that affect one version.

Reads the saved snapshot docs/research/data/suricata_advisories_2026-11-25.json
(source [28]) and prints how many advisories list a vulnerable range that
contains the given version (default 8.0.3, the version Ubuntu 26.04 ships).

The ranges are typed by hand by the advisory authors and are not always in the
same format, e.g. "< 8.0.7", ">= 8.0.0, < 8.0.5", "< 7.0.16, < 8.0.5" (one
condition per release branch). We therefore only look at the conditions that
mention the same major.minor branch (8.0.x) and require ALL of them to hold.
Ranges that do not mention the 8.0 branch at all are not counted, so the
result is a LOWER bound ("at least N").

Usage: python experiments/advisories_summary.py [version]
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

SNAPSHOT = Path(__file__).resolve().parent.parent / "docs/research/data/suricata_advisories_2026-11-25.json"


def as_tuple(text):
    return tuple(int(x) for x in text.split("."))


def affects(range_text, version):
    branch = version[:2]
    conditions = []
    for part in range_text.split(","):
        m = re.match(r"\s*(>=|<=|<|>|=)?\s*(\d+\.\d+\.\d+)\s*$", part)
        if not m:
            return False                     # unreadable range: do not count it
        op, ver = m.group(1) or "=", as_tuple(m.group(2))
        if ver[:2] == branch:                # only conditions about the 8.0 branch
            conditions.append((op, ver))
    if not conditions:
        return False
    checks = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, "<": lambda a, b: a < b,
              ">": lambda a, b: a > b, "=": lambda a, b: a == b}
    return all(checks[op](version, ver) for op, ver in conditions)


def main():
    version = as_tuple(sys.argv[1] if len(sys.argv) > 1 else "8.0.3")
    data = json.loads(SNAPSHOT.read_text())
    advisories = data["advisories"]
    hits = [a for a in advisories
            if any(r and affects(r, version) for r, _ in a["ranges"])]
    print(f"snapshot {data['retrieved']}: {len(advisories)} advisories in total")
    print(f"published per year:", dict(sorted(Counter(a['published_at'][:4] for a in advisories).items())))
    print(f"affecting {'.'.join(map(str, version))}: at least {len(hits)}",
          dict(Counter(a["severity"] for a in hits)))
    keywords = ("bypass", "evasion", "evading", "desync")
    bypass = [a for a in hits if any(k in a["summary"].lower() for k in keywords)]
    print(f"  of which the summary mentions bypass/evasion/desync: {len(bypass)}")
    for a in bypass:
        print(f"    {a['ghsa_id']}  {a['severity']:8}  {a['summary']}")


if __name__ == "__main__":
    main()
