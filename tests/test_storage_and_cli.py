"""The command line runs end to end and stores alerts in SQLite."""
from layerguard.__main__ import main
from layerguard.engine import Engine
from layerguard.layers import ALL_ATTACKS
from layerguard.packet_reader import capture_live
from layerguard.storage import load_alerts


def test_cli_analyses_pcap_and_saves_alerts(generated, tmp_path, capsys):
    pcap_dir, ground_truth = generated
    db = tmp_path / "alerts.db"
    assert main(["--pcap", str(pcap_dir / "mixed.pcap"), "--db", str(db)]) == 0
    rows = load_alerts(db)
    assert len(rows) == len(ground_truth["mixed.pcap"]["attacks"])
    assert {r["attack"] for r in rows} == set(ALL_ATTACKS)          # all 12
    scan = next(r for r in rows if r["attack"] == "port_scan")
    assert scan["count"] == 1000 and scan["repeat_count"] > 0     # final peak values saved
    assert scan["input_source"] == "pcap:mixed.pcap"
    assert "PORT_SCAN" in capsys.readouterr().out


def test_cli_reset_db(generated, tmp_path):
    pcap_dir, _ = generated
    db = tmp_path / "alerts.db"
    main(["--pcap", str(pcap_dir / "syn_flood.pcap"), "--db", str(db)])
    main(["--pcap", str(pcap_dir / "syn_flood.pcap"), "--db", str(db)])
    assert len(load_alerts(db)) == 2                      # two runs appended
    main(["--pcap", str(pcap_dir / "normal.pcap"), "--db", str(db), "--reset-db"])
    assert load_alerts(db) == []                          # emptied, and normal adds none


def test_cli_missing_pcap(capsys):
    assert main(["--pcap", "does/not/exist.pcap"]) == 2
    assert "not found" in capsys.readouterr().err


def test_live_capture_code_path(generated, config):
    """Live mode can't run without sudo here, so replay a PCAP through the
    same sniff() callback that live capture uses."""
    pcap_dir, _ = generated
    engine = Engine(config)
    capture_live(None, engine.process, offline=str(pcap_dir / "port_scan.pcap"))
    engine.finish()
    assert [a.attack for a in engine.alerts] == ["port_scan"]


def test_cli_replay(generated, tmp_path):
    """--replay goes through the same engine; a huge speed makes the waits tiny."""
    pcap_dir, _ = generated
    db = tmp_path / "alerts.db"
    assert main(["--replay", str(pcap_dir / "port_scan.pcap"), "--speed", "1000000",
                 "--db", str(db)]) == 0
    rows = load_alerts(db)
    assert [(r["attack"], r["source_ip"], r["count"]) for r in rows] == [
        ("port_scan", "192.168.1.70", 1000)]
    assert rows[0]["input_source"] == "replay:port_scan.pcap @1e+06x"


def test_cli_rejects_bad_speed(generated, capsys):
    pcap_dir, _ = generated
    assert main(["--replay", str(pcap_dir / "port_scan.pcap"), "--speed", "0"]) == 2
    assert "--speed" in capsys.readouterr().err
