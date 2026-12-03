"""Shared settings for the Phase 3 experiments: paths, PCAP sets, tool commands.

The three configurations compared (Task 4):
    layerguard          LayerGuard with config/rules.yaml
    suricata_default    Suricata 8.0.3 + the standard ruleset (ET Open via suricata-update)
    suricata_tuned      the same + our experiments/suricata/layerguard_equivalent.rules

Extra sensitivity check (not one of the three main configurations):
    suricata_default_extany   default ET Open, but EXTERNAL_NET set to "any". Our synthetic
                              attackers use 192.168.1.x, which the packaged yaml counts as
                              HOME_NET, so ET rules written "$EXTERNAL_NET -> $HOME_NET" can
                              never match them. This run shows how much that matters.
"""
import json
import shutil
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
DATA = PROJECT / "data"
RESULTS = PROJECT / "results"
RUNS = RESULTS / "runs"                 # per-run output (logs, databases), git-ignored
RAW = RESULTS / "raw"                   # normalised alerts + timings as JSON, git-ignored
SURICATA_DIR = PROJECT / "experiments" / "suricata"
SURICATA_DATA = SURICATA_DIR / "data"   # suricata-update output (ET Open), git-ignored
ET_RULES = SURICATA_DATA / "rules" / "suricata.rules"
CUSTOM_RULES = SURICATA_DIR / "layerguard_equivalent.rules"
TUNED_RULES = SURICATA_DATA / "rules" / "default_plus_layerguard_equivalent.rules"
SURICATA_YAML = Path("/etc/suricata/suricata.yaml")   # the packaged default config
PYTHON = PROJECT / ".venv" / "bin" / "python"
TIME = Path("/usr/bin/time")

CONFIGS = ["layerguard", "suricata_default", "suricata_tuned"]
CONFIG_LABELS = {"layerguard": "LayerGuard", "suricata_default": "Suricata (default ET Open)",
                 "suricata_tuned": "Suricata (ET Open + our rules)",
                 "suricata_default_extany": "Suricata (default ET Open, EXTERNAL_NET=any)"}
EXTRA_CONFIGS = ["suricata_default_extany"]


def load_json(path):
    return json.loads(Path(path).read_text())


# ---------------------------------------------------------------------------
# PCAP sets. Each item: (set name, pcap path, ground-truth entry or None)
# ---------------------------------------------------------------------------
def main_set():
    truth = load_json(DATA / "ground_truth.json")
    return [("main", DATA / "pcaps" / name, entry) for name, entry in truth.items()]


def evasion_set():
    truth = load_json(DATA / "ground_truth_evasion.json")
    return [("evasion", DATA / "pcaps" / "evasion" / name, entry)
            for name, entry in truth.items()]


def external_set():
    truth = load_json(PROJECT / "experiments" / "external_ground_truth.json")
    return [("external", PROJECT / entry["path"], entry) for name, entry in truth.items()
            if not name.startswith("_")]


def large_set():
    truth = load_json(DATA / "ground_truth_large.json")
    return [("large", DATA / "pcaps" / "large" / name, entry) for name, entry in truth.items()]


def all_sets():
    return {"main": main_set(), "evasion": evasion_set(), "external": external_set(),
            "large": large_set()}


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def layerguard_command(pcap: Path, out_dir: Path):
    db = out_dir / "alerts.db"
    return [str(PYTHON), "-m", "layerguard", "--pcap", str(pcap), "--db", str(db), "--reset-db"]


def suricata_command(config: str, pcap: Path, out_dir: Path, single_thread: bool = False):
    rules = TUNED_RULES if config == "suricata_tuned" else ET_RULES
    extra = []
    if config == "suricata_default_extany":
        extra = ["--set", "vars.address-groups.EXTERNAL_NET=any"]
    if single_thread:      # packets in recorded order -> the same alerts every time
        extra = extra + ["--runmode", "single"]
    return [shutil.which("suricata") or "suricata",
            "-c", str(SURICATA_YAML),
            "-r", str(pcap),
            "-l", str(out_dir),
            "-S", str(rules),
            # no control socket (it would try to create a file under /var/run)
            "--set", "unix-command.enabled=no"] + extra


def command_for(config: str, pcap: Path, out_dir: Path, single_thread: bool = False):
    if config == "layerguard":
        return layerguard_command(pcap, out_dir)
    return suricata_command(config, pcap, out_dir, single_thread)
