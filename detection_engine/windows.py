
from flow_reader import is_connection_attempt, TCP, ICMPV6

US_PER_SECOND = 1_000_000


def window_start(time_us, window_seconds):
    size_us = window_seconds * US_PER_SECOND
    return (time_us // size_us) * size_us


def is_probe(flow):
    """Unanswered connection attempt: TCP SYN whose handshake was never completed
    from this side (no ACK sent) or an ICMPv6 echo request. Used by the
    connection-pattern (host sweep) rule."""
    if flow["protocol"] == TCP:
        flags = flow.get("tcp_flag_counts") or {}
        return flags.get("syn", 0) >= 1 and flags.get("ack", 0) == 0
    return flow["protocol"] == ICMPV6




def new_source_acc():
    return {"attempts": 0, "dst_ports": set(), "dst_ips": set(),
            "service_attempts": {}, "bytes": 0, "probe_ips_by_port": {}}


def add_to_source(acc, flow):
    acc["attempts"] += 1
    port = flow["destination_port"]
    ip = flow["destination_ip"]
    acc["dst_ports"].add(port)
    acc["dst_ips"].add(ip)
    service = f"{ip}:{port}"
    acc["service_attempts"][service] = acc["service_attempts"].get(service, 0) + 1
    acc["bytes"] += flow["byte_count"]
    if is_probe(flow):
        acc["probe_ips_by_port"].setdefault(port, set()).add(ip)


def finalize_source(source_ip, start_us, window_seconds, acc):
    probed_port, probed_ips = None, 0
    for port, ips in acc["probe_ips_by_port"].items():
        if len(ips) > probed_ips or (len(ips) == probed_ips and probed_port is not None and port < probed_port):
            probed_port, probed_ips = port, len(ips)
    return {
        "key_type": "source",
        "source_ip": source_ip,
        "window_start_unix_us": start_us,
        "window_seconds": window_seconds,
        "connection_attempts": acc["attempts"],
        "unique_dst_ports": len(acc["dst_ports"]),
        "unique_dst_ips": len(acc["dst_ips"]),
        "dst_ips": sorted(acc["dst_ips"]),
        "service_attempts": dict(acc["service_attempts"]),
        "byte_count": acc["bytes"],
        # host sweep: most destination IPs probed on one port
        "max_probed_ips_same_port": probed_ips,
        "probed_port": probed_port,
    }


def build_source_windows(flows, window_seconds):
    groups = {}
    for flow in flows:
        if not is_connection_attempt(flow):
            continue
        key = (flow["source_ip"], window_start(flow["start_time_unix_us"], window_seconds))
        acc = groups.get(key)
        if acc is None:
            acc = groups[key] = new_source_acc()
        add_to_source(acc, flow)
    windows = [finalize_source(src, start, window_seconds, acc) for (src, start), acc in groups.items()]
    return sorted(windows, key=lambda w: (w["window_start_unix_us"], w["source_ip"]))




def new_destination_acc():
    return {"attempts": 0, "src_ips": set(), "dst_ports": set(), "per_second": {}}


def add_to_destination(acc, flow):
    acc["attempts"] += 1
    acc["src_ips"].add(flow["source_ip"])
    acc["dst_ports"].add(flow["destination_port"])
    second = flow["start_time_unix_us"] // US_PER_SECOND
    acc["per_second"][second] = acc["per_second"].get(second, 0) + 1


def finalize_destination(destination_ip, start_us, window_seconds, acc):
    return {
        "key_type": "destination",
        "destination_ip": destination_ip,
        "window_start_unix_us": start_us,
        "window_seconds": window_seconds,
        "connection_attempts": acc["attempts"],
        "unique_src_ips": len(acc["src_ips"]),
        "unique_dst_ports": len(acc["dst_ports"]),
        # F05: 1-second sub-windows - highest number of attempts in any single second
        "peak_attempts_per_second": max(acc["per_second"].values(), default=0),
    }


def build_destination_windows(flows, window_seconds):
    groups = {}
    for flow in flows:
        if not is_connection_attempt(flow):
            continue
        key = (flow["destination_ip"], window_start(flow["start_time_unix_us"], window_seconds))
        acc = groups.get(key)
        if acc is None:
            acc = groups[key] = new_destination_acc()
        add_to_destination(acc, flow)
    windows = [finalize_destination(dst, start, window_seconds, acc) for (dst, start), acc in groups.items()]
    return sorted(windows, key=lambda w: (w["window_start_unix_us"], w["destination_ip"]))