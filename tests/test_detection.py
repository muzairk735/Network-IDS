"""End-to-end tests: synthetic PCAP in, alerts out, compared to ground truth."""
import pytest

from layerguard.layers import ALL_ATTACKS, LAYER_OF
from helpers import describe, matches

# one recording per attack (plus the distributed SYN flood), by layer
ATTACK_FILES = [
    "arp_spoof.pcap", "mac_flood.pcap", "arp_scan.pcap",                     # Data Link
    "ping_sweep.pcap", "icmp_flood.pcap", "smurf.pcap",                      # Network
    "port_scan.pcap", "syn_flood.pcap", "syn_flood_distributed.pcap",        # Transport
    "stealth_scan.pcap",
    "brute_force.pcap", "dns_tunnel.pcap", "web_attack.pcap",                # Application
]
# Attacks where every packet carries a forged address, so no attacker can be named
UNNAMEABLE = {"mac_flood", "syn_flood"}


def test_every_attack_has_its_own_recording(generated):
    _, ground_truth = generated
    covered = {t["attack"] for f in ATTACK_FILES for t in ground_truth[f]["attacks"]}
    assert covered == set(ALL_ATTACKS) and len(ALL_ATTACKS) == 12


def test_normal_traffic_raises_no_alerts(analyse):
    alerts = analyse("normal.pcap")
    assert alerts == [], "false alarms on benign traffic:\n" + describe(alerts)


@pytest.mark.parametrize("pcap", ATTACK_FILES)
def test_each_attack_pcap_triggers_the_correct_alert(analyse, generated, pcap):
    _, ground_truth = generated
    alerts = analyse(pcap)
    for truth in ground_truth[pcap]["attacks"]:
        assert any(matches(a, truth) for a in alerts), (
            f"missed: {truth['description']}\nalerts were:\n" + describe(alerts))


@pytest.mark.parametrize("pcap", ATTACK_FILES)
def test_attack_pcap_raises_no_wrong_alerts(analyse, generated, pcap):
    """Every alert must correspond to a real attack in the file (no false alarms
    from the background traffic, no confusion between attack types)."""
    _, ground_truth = generated
    truths = ground_truth[pcap]["attacks"]
    for alert in analyse(pcap):
        assert any(matches(alert, t) for t in truths), f"unexpected alert:\n{describe([alert])}"


def test_mixed_pcap_triggers_all_twelve_attacks(analyse, generated):
    _, ground_truth = generated
    truths = ground_truth["mixed.pcap"]["attacks"]
    alerts = analyse("mixed.pcap")
    assert len(set(ALL_ATTACKS)) == 12
    assert {t["attack"] for t in truths} == set(ALL_ATTACKS)        # the file has all 12
    assert {a.attack for a in alerts} == set(ALL_ATTACKS)           # and we found all 12
    for truth in truths:
        assert any(matches(a, truth) for a in alerts), f"missed in mixed: {truth['description']}"
    for alert in alerts:
        assert any(matches(alert, t) for t in truths), f"unexpected alert:\n{describe([alert])}"


def test_alerts_carry_the_right_layer_and_fields(analyse):
    for alert in analyse("mixed.pcap"):
        assert alert.layer == LAYER_OF[alert.attack]
        assert alert.severity in ("low", "medium", "high")
        assert alert.rule and alert.explanation and alert.target
        assert alert.source_ip or alert.source_mac or alert.attack in UNNAMEABLE


def test_no_alert_spam(analyse, generated):
    """Thousands of attack packets, but only one alert per attack (repeats grouped)."""
    _, ground_truth = generated
    alerts = analyse("mixed.pcap")
    assert len(alerts) == len(ground_truth["mixed.pcap"]["attacks"]), describe(alerts)
    flood = next(a for a in alerts if a.attack == "syn_flood")
    assert flood.repeat_count > 1000      # 1500 SYNs were grouped into one alert
    for attack in ("mac_flood", "icmp_flood", "dns_tunnel", "web_attack"):
        assert sum(a.attack == attack for a in alerts) == 1, attack
