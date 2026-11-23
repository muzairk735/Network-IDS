"""The functions the dashboard uses to read alerts from SQLite."""
import sqlite3

import pytest

from dashboard import queries as q
from layerguard.__main__ import main
from layerguard.alerts import Alert
from layerguard.layers import LAYER_OF
from layerguard.storage import AlertStore


def make_alert(attack, t, severity="medium", ip=None, mac=None, target="10.0.0.1", **extra):
    return Alert(timestamp=t, attack=attack, layer=LAYER_OF[attack], severity=severity,
                 rule="test rule", target=target, explanation=f"{attack} at {t}",
                 source_ip=ip, source_mac=mac, **extra)


@pytest.fixture
def db(tmp_path):
    """A database with two runs and hand-made alerts whose answers we know."""
    path = tmp_path / "alerts.db"
    old = AlertStore(path, "pcap:old.pcap")
    old.run_id = "2026-01-01T00:00:00+00:00"
    old.alert_raised(make_alert("port_scan", 10, ip="10.0.0.99"))
    old.finished([])
    new = AlertStore(path, "replay:mixed.pcap @3x")
    new.run_id = "2026-02-01T00:00:00+00:00"
    for alert in [
        make_alert("arp_spoof", 100, "high", mac="de:ad:be:ef:00:66", target="10.0.0.254"),
        make_alert("port_scan", 110, "high", ip="10.0.0.7", mac="de:ad:be:ef:00:07"),
        make_alert("port_scan", 200, "medium", ip="10.0.0.7", mac="de:ad:be:ef:00:07",
                   target="10.0.0.2"),
        make_alert("syn_flood", 120, "high", target="10.0.0.1:80"),        # spoofed: no source
        make_alert("brute_force", 130, "medium", ip="10.0.0.9", target="10.0.0.1:22"),
    ]:
        new.alert_raised(alert)
    new.finished([])
    return path


def test_list_runs_newest_first(db):
    runs = q.list_runs(db)
    assert [(r["input_source"], r["alerts"]) for r in runs] == [
        ("replay:mixed.pcap @3x", 5), ("pcap:old.pcap", 1)]


def test_load_alerts_filters(db):
    latest = q.list_runs(db)[0]["run_id"]
    assert len(q.load_alerts(db)) == 6                                   # all runs
    assert len(q.load_alerts(db, run_id=latest)) == 5
    assert [a["timestamp"] for a in q.load_alerts(db, run_id=latest)] == [100, 110, 120, 130, 200]
    assert len(q.load_alerts(db, run_id=latest, layers=["L4 Transport"])) == 3
    assert len(q.load_alerts(db, attacks=["arp_spoof", "brute_force"])) == 2
    assert len(q.load_alerts(db, run_id=latest, severities=["high"])) == 3
    assert len(q.load_alerts(db, source="10.0.0.7")) == 2                # part of an IP
    assert len(q.load_alerts(db, source="de:ad:be:ef:00:66")) == 1      # a MAC
    assert q.load_alerts(db, source="no-such-thing") == []
    both = q.load_alerts(db, run_id=latest, layers=["L4 Transport"],
                         severities=["medium"])
    assert [a["target"] for a in both] == ["10.0.0.2"]                   # filters combine (AND)


def test_summary_and_layer_counts(db):
    alerts = q.load_alerts(db, run_id=q.list_runs(db)[0]["run_id"])
    s = q.summarize(alerts)
    assert s["total"] == 5
    assert {k: v for k, v in s["per_attack"].items() if v} == {
        "arp_spoof": 1, "port_scan": 2, "syn_flood": 1, "brute_force": 1}
    assert len(s["per_attack"]) == 12                     # every attack listed, even if 0
    assert s["per_severity"] == {"high": 3, "medium": 2, "low": 0}
    assert s["distinct_attackers"] == 3      # MAC ...66, 10.0.0.7, 10.0.0.9 (spoofed flood not counted)
    assert q.counts_by_layer(alerts) == [
        {"layer": "L2 Data Link", "alerts": 1},
        {"layer": "L3 Network", "alerts": 0},
        {"layer": "L4 Transport", "alerts": 3},
        {"layer": "L7 Application", "alerts": 1},
    ]
    # every layer / attack is listed even when it has no alerts
    assert [r["alerts"] for r in q.counts_by_layer([])] == [0, 0, 0, 0]
    by_attack = q.counts_by_attack(alerts)
    assert len(by_attack) == 12
    assert {r["attack"]: r["alerts"] for r in by_attack if r["alerts"]} == {
        "ARP spoofing": 1, "Port scan": 2, "SYN flood": 1, "Brute-force login": 1}
    assert [r["layer"] for r in by_attack] == (
        ["L2 Data Link"] * 3 + ["L3 Network"] * 3 + ["L4 Transport"] * 3 + ["L7 Application"] * 3)


def test_top_attackers(db):
    alerts = q.load_alerts(db, run_id=q.list_runs(db)[0]["run_id"])
    top = q.top_attackers(alerts)
    assert top[0]["attacker"] == "10.0.0.7" and top[0]["alerts"] == 2
    assert top[0]["worst_severity"] == "high" and top[0]["attacks"] == ["port_scan"]
    assert (top[0]["first_seen"], top[0]["last_seen"]) == (110, 200)
    assert [t["attacker"] for t in top[1:]] == [
        "de:ad:be:ef:00:66", q.UNKNOWN_SOURCE, "10.0.0.9"]    # ties: high before medium, then time
    assert len(q.top_attackers(alerts, limit=2)) == 2


def test_missing_or_empty_database(tmp_path):
    assert q.load_alerts(tmp_path / "missing.db") == []
    assert q.list_runs(tmp_path / "missing.db") == []
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()                   # a file with no alerts table yet
    assert q.load_alerts(empty) == [] and q.summarize([])["total"] == 0


def test_dashboard_cannot_modify_the_database(db):
    connection = q._connect(db)
    with pytest.raises(sqlite3.OperationalError):
        connection.execute("DELETE FROM alerts")


def test_queries_on_a_real_mixed_pcap_run(generated, tmp_path):
    pcap_dir, ground_truth = generated
    path = tmp_path / "real.db"
    main(["--pcap", str(pcap_dir / "mixed.pcap"), "--db", str(path)])
    alerts = q.load_alerts(path)
    s = q.summarize(alerts)
    assert s["total"] == len(ground_truth["mixed.pcap"]["attacks"]) == 16
    assert all(n >= 1 for n in s["per_attack"].values())        # all 12 attacks shown
    # L2: 2 ARP spoof + MAC flood + ARP scan; L3: 3; L4: port scan x2 (one from the
    # stealth scan), SYN flood x2 (single + distributed), stealth scan; L7: 2 brute force + 2
    assert [r["alerts"] for r in q.counts_by_layer(alerts)] == [4, 3, 5, 4]
    # attackers named: everyone except the MAC flood and the distributed SYN flood
    assert s["distinct_attackers"] == 12
    for attack in q.ATTACK_ORDER:                               # the attack filter works for each
        assert q.load_alerts(path, attacks=[attack])
