"""Loading and checking config/rules.yaml.

If a setting is missing or misspelled we stop immediately with a clear
message, instead of crashing later in the middle of an analysis.
"""
from pathlib import Path

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"

# section name -> settings that must exist in that section
REQUIRED_SETTINGS = {
    # L2 Data Link
    "arp_spoof": ["window_seconds", "max_macs_per_ip", "severity"],
    "mac_flood": ["window_seconds", "max_new_macs", "severity"],
    "arp_scan": ["window_seconds", "max_distinct_ips", "high_severity_ips"],
    # L3 Network
    "ping_sweep": ["window_seconds", "max_distinct_hosts", "high_severity_hosts"],
    "icmp_flood": ["window_seconds", "max_echo_requests", "high_severity_echo_requests"],
    "smurf": ["window_seconds", "max_broadcast_pings", "local_networks", "severity"],
    # L4 Transport
    "port_scan": ["window_seconds", "max_distinct_ports", "high_severity_ports"],
    "syn_flood": ["window_seconds", "max_half_open", "high_severity_half_open",
                  "distributed_min_sources"],
    "stealth_scan": ["window_seconds", "max_odd_packets", "high_severity_packets"],
    # L7 Application
    "brute_force": ["services", "high_severity_attempts"],
    "dns_tunnel": ["dns_port", "window_seconds", "max_name_length", "max_label_length",
                   "entropy_min_label_length", "max_label_entropy",
                   "max_suspicious_queries", "max_queries", "high_severity_queries"],
    "web_attack": ["http_ports", "window_seconds", "high_severity_requests", "patterns"],
    # general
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
    for category, patterns in config["web_attack"]["patterns"].items():
        if not patterns or any(not isinstance(p, str) or not p.strip() for p in patterns):
            raise ConfigError(f"{path}: web_attack pattern list '{category}' must contain "
                              f"non-empty text patterns")
    return config
