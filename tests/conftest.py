"""Shared test setup.

The synthetic PCAPs are generated fresh into a temporary folder once per
test session, so the tests never depend on stale files in data/pcaps/.
"""
import pytest

from layerguard.config import load_config
from layerguard.engine import Engine
from layerguard.packet_reader import read_pcap
from pcapgen.__main__ import build_all


@pytest.fixture(scope="session")
def generated(tmp_path_factory):
    out = tmp_path_factory.mktemp("generated")
    ground_truth = build_all(out)
    return out / "pcaps", ground_truth


@pytest.fixture(scope="session")
def config():
    return load_config()


@pytest.fixture(scope="session")
def analyse(generated, config):
    """analyse("mixed.pcap") -> list of alerts (results are cached)."""
    pcap_dir, _ = generated
    cache = {}

    def run(name, cfg=None):
        if cfg is not None:                      # custom config: don't cache
            return Engine(cfg).run(read_pcap(pcap_dir / name))
        if name not in cache:
            cache[name] = Engine(config).run(read_pcap(pcap_dir / name))
        return cache[name]
    return run
