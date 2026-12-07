from datetime import datetime
import ipaddress
import uuid

ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "6", "17", "1"}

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
    return normalized

def validate_detection_id(det_id):
    if not det_id or len(det_id) > 128 or not all(c.isalnum() or c in "-_" for c in det_id):
        raise ValueError("Invalid detection ID format.")