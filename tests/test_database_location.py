"""Task 0 (Phase 2.5): one database for every mode, saved immediately, safe under sudo.

The bug: during the live demo, LayerGuard (run with sudo) saved its alert to
data/live_alerts.db while the dashboard showed data/alerts.db. These tests make
sure every part of LayerGuard now uses the same file, that alerts reach that
file at once, and that a sudo run hands the file back to the normal user.
"""
import os
import sys

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import queries
from layerguard import __main__ as cli
from layerguard import demo, engine as engine_module, packet_reader, storage
from layerguard.alerts import Alert
from layerguard.engine import Engine
from layerguard.paths import DB_PATH, PROJECT_ROOT, in_project
from layerguard.storage import AlertStore, DatabaseNotWritable


def an_alert(t=100.0, count=16):
    return Alert(timestamp=t, attack="port_scan", layer="L4 Transport", severity="medium",
                 rule="r", target="127.0.0.1", explanation=f"tried {count} ports", count=count,
                 source_ip="127.0.0.1")


# --- one fixed database ---------------------------------------------------------
def test_the_database_lives_inside_the_project():
    assert DB_PATH == PROJECT_ROOT / "data" / "alerts.db"


@pytest.mark.parametrize("mode", [["--pcap", "x.pcap"], ["--replay", "x.pcap"], ["--live", "lo"]])
def test_every_cli_mode_uses_the_same_database(mode):
    assert in_project(cli.parse_args(mode).db) == DB_PATH


def test_demo_and_dashboard_use_the_same_database(monkeypatch):
    assert in_project(demo.parse_args([]).db) == DB_PATH
    # Start the real dashboard page with no --db and read its "Alert database" box.
    monkeypatch.setattr(sys, "argv", ["app.py"])
    app = AppTest.from_file("../dashboard/app.py", default_timeout=60)
    app.run()
    assert not app.exception, app.exception
    assert app.sidebar.text_input[0].value == "data/alerts.db"


def test_relative_paths_do_not_depend_on_the_current_folder(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)               # e.g. sudo started from another folder
    assert in_project("data/alerts.db") == DB_PATH
    assert in_project(tmp_path / "x.db") == tmp_path / "x.db"   # absolute: unchanged


# --- alerts are saved immediately -------------------------------------------------
def test_new_alert_is_visible_to_the_dashboard_before_the_run_ends(tmp_path):
    db = tmp_path / "alerts.db"
    store = AlertStore(db, "live:lo")
    store.alert_raised(an_alert())
    # The run is still going (finished() not called). The dashboard opens the
    # file read-only with its own connection, exactly like here:
    rows = queries.load_alerts(db)
    assert [(r["attack"], r["input_source"]) for r in rows] == [("port_scan", "live:lo")]
    store.finished([])


def test_idle_live_capture_still_saves_updates(tmp_path, monkeypatch):
    """When the network goes quiet, live mode calls engine.idle() every second,
    which saves an alert's growing numbers without waiting for the next packet."""
    monkeypatch.setattr(engine_module, "FLUSH_EVERY_SECONDS", 0)
    db = tmp_path / "alerts.db"
    store = AlertStore(db, "live:lo")
    engine = Engine({**_all_detectors_off(), "alerts": {"repeat_suppress_seconds": 60},
                     "tracker": {"cleanup_interval_seconds": 30}}, sinks=[store])
    alert = an_alert()
    store.alert_raised(alert)
    alert.count, alert.explanation = 500, "tried 500 ports"
    store.alert_updated(alert)                       # pending, not yet on disk
    assert queries.load_alerts(db)[0]["count"] == 16
    engine.idle()                                    # what capture_live calls each second
    assert queries.load_alerts(db)[0]["count"] == 500
    store.finished([])


def _all_detectors_off():
    from layerguard.detectors import DETECTOR_CLASSES
    return {name: {"enabled": False} for name in DETECTOR_CLASSES}


def test_capture_loop_calls_idle_every_slice(monkeypatch):
    """capture_live listens in 1-second slices and calls on_idle after each one."""
    calls = {"sniff": 0, "idle": 0, "closed": False}

    class FakeSocket:
        def close(self):
            calls["closed"] = True

    def fake_sniff(**kwargs):
        assert kwargs["timeout"] == 1 and isinstance(kwargs["opened_socket"], FakeSocket)
        calls["sniff"] += 1
        if calls["sniff"] == 3:
            raise KeyboardInterrupt                  # the user presses Ctrl+C

    import scapy.sendrecv
    monkeypatch.setattr(scapy.sendrecv, "sniff", fake_sniff)
    monkeypatch.setattr(packet_reader, "open_capture_socket", lambda iface: FakeSocket())
    with pytest.raises(KeyboardInterrupt):
        packet_reader.capture_live("lo", lambda p: None,
                                   on_idle=lambda: calls.__setitem__("idle", calls["idle"] + 1))
    assert calls == {"sniff": 3, "idle": 2, "closed": True}


def test_loopback_capture_skips_duplicate_outgoing_copies(monkeypatch):
    from scapy.config import conf
    monkeypatch.setattr(conf, "L2socket", lambda iface: ("skips outgoing", iface))
    monkeypatch.setattr(conf, "L2listen", lambda iface: ("keeps outgoing", iface))
    assert packet_reader.open_capture_socket("lo") == ("skips outgoing", "lo")
    assert packet_reader.open_capture_socket("eth0") == ("keeps outgoing", "eth0")


# --- sudo and file ownership --------------------------------------------------------
def test_sudo_run_gives_the_database_back_to_the_real_user(monkeypatch, tmp_path):
    changed = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)                 # pretend we are root
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setenv("SUDO_GID", "1000")
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: changed.append((path, uid, gid)))
    db = tmp_path / "new_folder" / "alerts.db"
    AlertStore(db, "live:lo").finished([])
    assert (db.parent, 1000, 1000) in changed      # the folder we created
    assert (db, 1000, 1000) in changed             # and the database file


def test_existing_folder_is_not_handed_over(monkeypatch, tmp_path):
    changed = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: changed.append(path))
    AlertStore(tmp_path / "alerts.db", "live:lo").finished([])
    assert changed == [tmp_path / "alerts.db"]     # e.g. never hand over /tmp itself


def test_normal_run_changes_no_ownership(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "chown", lambda *a: pytest.fail("chown must not be called"))
    monkeypatch.delenv("SUDO_UID", raising=False)
    AlertStore(tmp_path / "alerts.db", "pcap:x").finished([])


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write to any file")
def test_unwritable_database_gives_the_fix_command(tmp_path, generated, capsys):
    db = tmp_path / "alerts.db"
    AlertStore(db, "x").finished([])
    db.chmod(0o444)                                # like a file that belongs to root
    with pytest.raises(DatabaseNotWritable, match="sudo chown"):
        AlertStore(db, "x")
    pcap_dir, _ = generated
    assert cli.main(["--pcap", str(pcap_dir / "port_scan.pcap"), "--db", str(db)]) == 1
    assert "rm -f" in capsys.readouterr().err
