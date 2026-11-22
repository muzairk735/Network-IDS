"""The rules file really controls detection (nothing is hard-coded)."""
import copy

import pytest
import yaml

from layerguard.config import ConfigError, load_config


def test_default_config_loads():
    config = load_config()
    assert config["port_scan"]["max_distinct_ports"] == 15


def test_missing_setting_gives_clear_error(tmp_path, config):
    broken = copy.deepcopy(config)
    del broken["syn_flood"]["max_half_open"]
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(broken))
    with pytest.raises(ConfigError, match="max_half_open"):
        load_config(path)


def test_raising_threshold_in_config_changes_detection(analyse, config):
    # The scan in port_scan.pcap touches 1000 ports. Demand more than 1000:
    # the same traffic must no longer be reported as a scan.
    relaxed = copy.deepcopy(config)
    relaxed["port_scan"]["max_distinct_ports"] = 1000
    assert [a for a in analyse("port_scan.pcap", relaxed) if a.attack == "port_scan"] == []


def test_disabling_a_detector(analyse, config):
    off = copy.deepcopy(config)
    off["syn_flood"]["enabled"] = False
    assert [a for a in analyse("syn_flood.pcap", off) if a.attack == "syn_flood"] == []
