from datetime import datetime
import ipaddress
import uuid

PROTOCOL_NUMBERS = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "6": 6, "17": 17, "1": 1, "58": 58}
ALLOWED_PROTOCOLS = set(PROTOCOL_NUMBERS)
KNOWN_FEATURES = {"connection_attempts", "unique_dst_ports", "unique_dst_ips", "byte_count"}
CONFIG_SCHEMA = {
    ("rules", "port_scan"): {"window_seconds": "int", "min_unique_dst_ports": "int"},
    ("rules", "brute_force"): {"window_seconds": "int", "min_attempts": "int", "ports": "ports"},
    ("rules", "connection_pattern"): {"window_seconds": "int", "min_unique_dst_ips": "int"},
    ("rules", "dos"): {"window_seconds": "int", "min_attempts_to_destination": "int",
                       "max_unique_dst_ports": "int", "min_attempts_per_second": "num0"},
    ("statistical",): {"window_seconds": "int", "baseline_seconds": "int",
                       "z_threshold": "num", "min_std": "num"},
    ("evaluation",): {"window_seconds": "int"},
}

def parse_int_param(args, name, default, min_val=1, max_val=None):
    raw = args.get(name)
    if raw is None:
        return default
    try:
        val = int(raw)
    except (ValueError, TypeError):
        raise ValueError(f"Parameter '{name}' must be a valid integer.")
    if min_val is not None and val < min_val:
        raise ValueError(f"Parameter '{name}' must be >= {min_val}.")
    if max_val is not None and val > max_val:
        raise ValueError(f"Parameter '{name}' must be <= {max_val}.")
    return val

def validate_port(raw_port, name="port"):
    try:
        port = int(raw_port)
    except (ValueError, TypeError):
        raise ValueError(f"Parameter '{name}' must be a valid integer port.")
    if port < 1 or port > 65535:
        raise ValueError(f"Parameter '{name}' must be between 1 and 65535.")
    return port

def validate_ip(value, name):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"Parameter '{name}' must be a valid IPv4 or IPv6 address.")

def validate_iso_timestamp(value, name):
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"Parameter '{name}' must be a valid ISO-8601 timestamp.")

def validate_protocol(value):
    normalized = str(value).strip().upper()
    if normalized not in ALLOWED_PROTOCOLS:
        raise ValueError(f"Parameter 'protocol' must be one of {sorted(ALLOWED_PROTOCOLS)}.")
    return PROTOCOL_NUMBERS[normalized]


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate_detection_config(config):
    if not isinstance(config, dict):
        raise ValueError("Detection configuration must be a JSON object.")
    errors = []
    for path, keys in CONFIG_SCHEMA.items():
        section = config
        for part in path:
            section = section.get(part) if isinstance(section, dict) else None
        if section is None:
            continue
        name = ".".join(path)
        if not isinstance(section, dict):
            errors.append(f"{name}: must be an object")
            continue
        if "enabled" in section and not isinstance(section["enabled"], bool):
            errors.append(f"{name}.enabled: must be true or false")
        for key, kind in keys.items():
            if key not in section:
                if kind != "num0":
                    errors.append(f"{name}.{key}: missing")
                continue
            v = section[key]
            if kind == "int" and not (isinstance(v, int) and not isinstance(v, bool) and v > 0):
                errors.append(f"{name}.{key}: must be a positive integer")
            elif kind == "num" and not (_number(v) and v > 0):
                errors.append(f"{name}.{key}: must be a positive number")
            elif kind == "num0" and not (_number(v) and v >= 0):
                errors.append(f"{name}.{key}: must be a number >= 0")
            elif kind == "ports" and not (isinstance(v, list) and v and all(
                    isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in v)):
                errors.append(f"{name}.{key}: must be a non-empty list of ports 1-65535")
    stat = config.get("statistical")
    if isinstance(stat, dict) and "features" in stat:
        feats = stat["features"]
        if not (isinstance(feats, list) and feats and set(feats) <= KNOWN_FEATURES):
            errors.append(f"statistical.features: must be a non-empty subset of {sorted(KNOWN_FEATURES)}")
    if errors:
        raise ValueError("Invalid detection configuration: " + "; ".join(errors))

def validate_detection_id(det_id):
    if not det_id or len(det_id) > 128 or not all(c.isalnum() or c in "-_" for c in det_id):
        raise ValueError("Invalid detection ID format.")