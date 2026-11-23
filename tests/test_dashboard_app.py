"""Run the real dashboard page with Streamlit's built-in tester (no browser needed)."""
import sys

from streamlit.testing.v1 import AppTest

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
    assert metrics["Total alerts"] == "6"
    assert metrics["Distinct attackers"] == "5"
    assert metrics["ARP spoofing"] == "2" and metrics["Brute-force login"] == "2"
    assert "Alerts by network layer" in [s.value for s in app.subheader]
    assert len(app.table) == 2                          # top attackers + alert table


def test_dashboard_with_no_database_yet(monkeypatch, tmp_path):
    app = run_app(monkeypatch, tmp_path / "does_not_exist.db")
    assert {m.label: m.value for m in app.metric}["Total alerts"] == "0"
    assert any("No alerts to show yet" in i.value for i in app.info)
