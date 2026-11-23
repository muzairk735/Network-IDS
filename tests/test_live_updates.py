"""While an analysis is still running, the database already shows growing numbers
(that is what lets the dashboard update live)."""
from layerguard import engine as engine_module
from layerguard.engine import Engine
from layerguard.packet_reader import read_pcap
from layerguard.storage import AlertStore, load_alerts


def test_peak_values_reach_the_database_before_the_run_ends(monkeypatch, generated, config,
                                                            tmp_path):
    monkeypatch.setattr(engine_module, "FLUSH_EVERY_SECONDS", 0)   # flush after every packet
    pcap_dir, _ = generated
    db = tmp_path / "alerts.db"
    engine = Engine(config, sinks=[AlertStore(db, "test")])
    for packet in read_pcap(pcap_dir / "port_scan.pcap"):
        engine.process(packet)
    # finish() has NOT been called yet, but the row already has the final numbers
    [row] = load_alerts(db)
    assert row["count"] == 1000 and row["repeat_count"] == 984 and row["severity"] == "high"
    engine.finish()
