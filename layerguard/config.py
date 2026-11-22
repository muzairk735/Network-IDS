"""Loading and checking config/rules.yaml.

If a setting is missing or misspelled we stop immediately with a clear
message, instead of crashing later in the middle of an analysis.
"""
from pathlib import Path

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"

# section name -> settings that must exist in that section
REQUIRED_SETTINGS = {
    "arp_spoof": ["window_seconds", "max_macs_per_ip", "severity"],
    "port_scan": ["window_seconds", "max_distinct_ports", "high_severity_ports"],
    "syn_flood": ["window_seconds", "max_half_open", "high_severity_half_open"],
    "brute_force": ["services", "high_severity_attempts"],
    "alerts": ["repeat_suppress_seconds"],
    "tracker": ["cleanup_interval_seconds"],
}
REQUIRED_SERVICE_SETTINGS = ["name", "kind", "port", "window_seconds", "max_attempts"]


class ConfigError(Exception):
    """The rules file is missing a setting or has an invalid value."""


def load_config(path=None) -> dict:
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    if not path.exists():
        raise ConfigError(f"Config file not found: {path}")
    with open(path) as f:
        config = yaml.safe_load(f) or {}

    for section, keys in REQUIRED_SETTINGS.items():
        if section not in config:
            raise ConfigError(f"{path}: missing section '{section}'")
        for key in keys:
            if key not in config[section]:
                raise ConfigError(f"{path}: section '{section}' is missing '{key}'")

    for service in config["brute_force"]["services"]:
        for key in REQUIRED_SERVICE_SETTINGS:
            if key not in service:
                raise ConfigError(f"{path}: a brute_force service is missing '{key}'")
        if service["kind"] not in ("ssh", "http"):
            raise ConfigError(f"{path}: brute_force service kind must be 'ssh' or 'http', "
                              f"got '{service['kind']}'")
        if service["kind"] == "http":
            for key in ("login_paths", "failure_status_codes"):
                if key not in service:
                    raise ConfigError(f"{path}: http service '{service['name']}' needs '{key}'")
    return config
