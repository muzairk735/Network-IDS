"""Run the real dashboard page with Streamlit's built-in tester (no browser needed)."""
import sys

from streamlit.testing.v1 import AppTest

from dashboard import queries as q
from layerguard.__main__ import main


def run_app(monkeypatch, db_path):
    monkeypatch.setattr(sys, "argv", ["app.py", "--db", str(db_path)])
    app = AppTest.from_file("../dashboard/app.py", default_timeout=60)   # relative to this test file
    app.run()
    assert not app.exception, app.exception
    return app


def test_dashboard_shows_the_alerts(monkeypatch, generated, tmp_path):
    pcap_dir, _ = generated
    db = tmp_path / "alerts.db"
    main(["--pcap", str(pcap_dir / "mixed.pcap"), "--db", str(db)])
    app = run_app(monkeypatch, db)
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["Total alerts"] == "16"
    assert metrics["Distinct attackers"] == "12"
    assert metrics["ARP spoofing"] == "2" and metrics["Brute-force login"] == "2"
    for title in q.ATTACK_TITLES.values():              # a tile for each of the 12 attacks
        assert int(metrics[title]) >= 1, title
    assert "Alerts by network layer" in [s.value for s in app.subheader]
    assert "The twelve attacks, in plain language" in [s.value for s in app.subheader]
    assert len(app.table) == 2                          # top attackers + alert table
    # the info panel explains all 12, with rule numbers taken from rules.yaml
    captions = " ".join(c.value for c in app.caption)
    assert "More than 50 different source MACs in 10 s." in captions
    assert "Rule: A web request containing a known attack pattern" in captions


def test_dashboard_with_no_database_yet(monkeypatch, tmp_path):
    app = run_app(monkeypatch, tmp_path / "does_not_exist.db")
    assert {m.label: m.value for m in app.metric}["Total alerts"] == "0"
    assert any("No alerts to show yet" in i.value for i in app.info)


def test_dashboard_filters_by_layer(monkeypatch, generated, tmp_path):
    pcap_dir, _ = generated
    db = tmp_path / "alerts.db"
    main(["--pcap", str(pcap_dir / "mixed.pcap"), "--db", str(db)])
    app = run_app(monkeypatch, db)
    app.sidebar.multiselect[0].set_value(["L3 Network"]).run()     # "Network layer" filter
    assert not app.exception, app.exception
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["Total alerts"] == "3"
    assert metrics["Ping sweep"] == metrics["ICMP flood"] == metrics["Smurf attack"] == "1"
    assert metrics["Port scan"] == "0"
