"""Helpers for comparing LayerGuard's alerts with the ground truth."""


def matches(alert, truth: dict) -> bool:
    """Does this alert correctly describe this ground-truth attack?

    Right attack type, right target, right attacker, and the alert was raised
    while the attack was going on.
    """
    if alert.attack != truth["attack"] or alert.target != truth["target"]:
        return False
    if truth["attack"] == "arp_spoof":
        right_attacker = alert.source_mac == truth["attacker_mac"]   # ARP lives at layer 2: MAC
    else:
        right_attacker = alert.source_ip == truth["attacker_ip"]
    on_time = truth["start"] <= alert.timestamp <= truth["end"]
    return right_attacker and on_time


def describe(alerts) -> str:
    return "\n".join(f"  {a.attack} {a.source} -> {a.target} @ {a.time_iso}" for a in alerts) \
        or "  (no alerts)"
