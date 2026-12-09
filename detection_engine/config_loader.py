
import copy
import json
import os
import tomllib
import urllib.request

KNOWN_FEATURES = {"connection_attempts", "unique_dst_ports", "unique_dst_ips", "byte_count"}


SCHEMA = {
    ("rules", "port_scan"): {"window_seconds": "int", "min_unique_dst_ports": "int"},
    ("rules", "brute_force"): {"window_seconds": "int", "min_attempts": "int", "ports": "ports"},
    ("rules", "connection_pattern"): {"window_seconds": "int", "min_unique_dst_ips": "int"},
    ("rules", "dos"): {"window_seconds": "int", "min_attempts_to_destination": "int",
                       "max_unique_dst_ports": "int", "min_attempts_per_second": "num0"},
    ("statistical",): {"window_seconds": "int", "baseline_seconds": "int",
                       "z_threshold": "num", "min_std": "num"},
}


def load_file(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


def deep_merge(base, override):
    """Copy of base with override's values on top (nested dicts merged)."""
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate(config):
    """Return a list of problems (empty list = valid)."""
    if not isinstance(config, dict):
        return ["configuration is not an object"]
    errors = []
    for path, keys in SCHEMA.items():
        section = config
        for part in path:
            section = section.get(part) if isinstance(section, dict) else None
        if section is None:
            continue  # optional section (rule not configured = not used)
        name = ".".join(path)
        if not isinstance(section, dict):
            errors.append(f"{name}: not a table")
            continue
        if "enabled" in section and not isinstance(section["enabled"], bool):
            errors.append(f"{name}.enabled: must be true/false")
        for key, kind in keys.items():
            if key not in section:
                if kind != "num0":
                    errors.append(f"{name}.{key}: missing")
                continue
            v = section[key]
            if kind == "int" and not (isinstance(v, int) and not isinstance(v, bool) and v > 0):
                errors.append(f"{name}.{key}: must be a positive integer")
            elif kind == "num" and not (_is_number(v) and v > 0):
                errors.append(f"{name}.{key}: must be a positive number")
            elif kind == "num0" and not (_is_number(v) and v >= 0):
                errors.append(f"{name}.{key}: must be a number >= 0")
            elif kind == "ports" and not (isinstance(v, list) and v and all(
                    isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in v)):
                errors.append(f"{name}.{key}: must be a non-empty list of ports")
    stat = config.get("statistical")
    if isinstance(stat, dict) and "features" in stat:
        feats = stat["features"]
        if not (isinstance(feats, list) and feats and set(feats) <= KNOWN_FEATURES):
            errors.append(f"statistical.features: must be a non-empty subset of {sorted(KNOWN_FEATURES)}")
    elif isinstance(stat, dict):
        errors.append("statistical.features: missing")
    return errors


def fetch(url, timeout=3.0):
    """GET the configuration JSON from the backend."""
    token = os.environ.get("NETGUARD_CONFIG_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load(path, url=None, timeout=3.0):
    """File config overlaid with the backend config. Returns (config, source, problem)."""
    base = load_file(path)
    errors = validate(base)
    if errors:
        raise ValueError(f"invalid config file {path}: {'; '.join(errors)}")
    if not url:
        return base, "file", None
    try:
        remote = fetch(url, timeout)
    except Exception as e:  # backend down / not started yet -> keep the file config
        return base, "file", f"backend config unavailable ({e})"
    if not isinstance(remote, dict):
        return base, "file", "backend config is not an object"
    merged = deep_merge(base, remote)
    errors = validate(merged)
    if errors:
        return base, "file", f"backend config rejected: {'; '.join(errors)}"
    return merged, "backend", None