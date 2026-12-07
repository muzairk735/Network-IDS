"""Run the real dashboard page with Streamlit's built-in tester (no browser needed)."""
import sys

from streamlit.testing.v1 import AppTest

from dashboard import queries as q
from layerguard.__main__ import main


def run_app(monkeypatch, db_path, tab=None):
    monkeypatch.setattr(sys, "argv", ["app.py", "--db", str(db_path)])
    app = AppTest.from_file("../dashboard/app.py", default_timeout=60)   # relative to this test file
    if tab:
        app.session_state["tab"] = tab          # open another tab, as a click would
    app.run()
    assert not app.exception, app.exception
    return app


def page_text(app) -> str:
    return " ".join(m.value for m in app.markdown) + " ".join(c.value for c in app.caption)


def analysed_db(generated, tmp_path):
    pcap_dir, _ = generated
    db = tmp_path / "alerts.db"
    main(["--pcap", str(pcap_dir / "mixed.pcap"), "--db", str(db)])
    return db


def test_overview_shows_the_alerts(monkeypatch, generated, tmp_path):
    app = run_app(monkeypatch, analysed_db(generated, tmp_path))
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["Total alerts"] == "16"
    assert metrics["Distinct attackers"] == "12"
    assert metrics["ARP spoofing"] == "2" and metrics["Brute-force login"] == "2"
    for title in q.ATTACK_TITLES.values():              # a tile for each of the 12 attacks
        assert int(metrics[title]) >= 1, title
    text = page_text(app)
    assert "Analysing:</b> pcap:mixed.pcap" in text     # the newest run is shown
    assert "Latest alerts" in text
    for layer in q.LAYER_ORDER:                         # one card per layer
        assert layer in text
    assert "L4" not in text and "L7" not in text        # layer names only, no numbers


def test_alerts_tab_shows_a_table_and_filters(monkeypatch, generated, tmp_path):
    db = analysed_db(generated, tmp_path)
    app = run_app(monkeypatch, db, tab="🚨 Alerts")
    assert len(app.table) == 1 and app.table[0].value.shape[0] == 16
    assert "Rule that fired" not in app.table[0].value.columns    # no technical column
    app.get("button_group")[0].set_value(["Network"]).run()      # the "Layer" filter
    assert not app.exception, app.exception
    attacks = set(app.table[0].value["Attack"])
    assert attacks == {"Ping sweep", "ICMP flood", "Smurf attack"}


def test_other_tabs_render(monkeypatch, generated, tmp_path):
    db = analysed_db(generated, tmp_path)
    assert "When did each attack happen?" in page_text(run_app(monkeypatch, db, tab="⏱️ Timeline"))
    attackers = page_text(run_app(monkeypatch, db, tab="🎯 Attackers"))
    assert "192.168.1.70" in attackers                  # the port scanner is listed
    guide = page_text(run_app(monkeypatch, db, tab="📚 Attack guide"))
    # the guide explains all 12, with numbers taken from rules.yaml
    assert "more than 50 different devices appear within 10 seconds." in guide
    assert "Alert when a web request contains a known attack phrase" in guide


def test_dashboard_with_no_database_yet(monkeypatch, tmp_path):
    app = run_app(monkeypatch, tmp_path / "does_not_exist.db")
    assert {m.label: m.value for m in app.metric}["Total alerts"] == "0"
    assert "Waiting for LayerGuard to start" in page_text(app)
    assert not app.info                                  # no "no alerts yet" message box


def test_web_attack_text_is_shown_safely(monkeypatch, tmp_path):
    """Alert text comes from packets; HTML in it must be shown as text, not run."""
    from layerguard.alerts import Alert
    from layerguard.storage import AlertStore
    store = AlertStore(tmp_path / "x.db", input_source="pcap:x.pcap")
    store.alert_raised(Alert(timestamp=1.0, attack="web_attack", layer="Application",
                             severity="high", rule="r", target="<b>bold</b>",
                             explanation="<script>alert(1)</script>", count=1,
                             source_ip="10.0.0.9"))
    store.flush()
    text = page_text(run_app(monkeypatch, tmp_path / "x.db"))
    assert "&lt;script&gt;" in text and "<script>alert" not in text
