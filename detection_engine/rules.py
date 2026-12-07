from windows import build_source_windows, build_destination_windows

SOURCE_RULES = ["port_scan", "brute_force", "connection_pattern"]
DESTINATION_RULES = ["dos"]


def raw_detection(det_type, method, source_ip, destination_ip, destination_ips,
                  window, evidence, thresholds):
    score = max(evidence[name] / limit for name, limit in thresholds.items())
    return {
        "type": det_type,
        "methods": [method],
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_ips": destination_ips,
        "window_start_unix_us": window["window_start_unix_us"],
        "window_seconds": window["window_seconds"],
        "evidence": evidence,
        "thresholds": thresholds,
        "score": round(score, 2),
        "statistical_evidence": None,
    }


def port_scan(window, cfg):
    ports = window["unique_dst_ports"]
    if ports < cfg["min_unique_dst_ports"]:
        return []
    destination = window["dst_ips"][0] if window["unique_dst_ips"] == 1 else "multiple"
    return [raw_detection(
        "PORT_SCAN", "rule", window["source_ip"], destination, window["dst_ips"], window,
        evidence={"uniqueDstPorts": ports, "connectionAttempts": window["connection_attempts"]},
        thresholds={"uniqueDstPorts": cfg["min_unique_dst_ports"]},
    )]


def brute_force(window, cfg):
    detections = []
    for service, attempts in window["service_attempts"].items():
        ip, port = service.rsplit(":", 1)
        if int(port) in cfg["ports"] and attempts >= cfg["min_attempts"]:
            detections.append(raw_detection(
                "BRUTE_FORCE", "rule", window["source_ip"], ip, [ip], window,
                evidence={"connectionAttempts": attempts, "destinationPort": int(port)},
                thresholds={"connectionAttempts": cfg["min_attempts"]},
            ))
    return detections


def connection_pattern(window, cfg):
    """Abnormal connection pattern (host sweep): one source sends unanswered
    connection attempts (TCP SYN without ACK, ICMPv6 echo) to many different
    hosts on the same port - typical for network reconnaissance or worm spreading.
    Normal clients complete their handshakes, so they are not counted."""
    probed = window["max_probed_ips_same_port"]
    if probed < cfg["min_unique_dst_ips"]:
        return []
    return [raw_detection(
        "SUSPICIOUS_CONNECTION_PATTERN", "rule", window["source_ip"], "multiple", window["dst_ips"], window,
        evidence={"probedDstIps": probed, "destinationPort": window["probed_port"],
                  "uniqueDstIps": window["unique_dst_ips"],
                  "connectionAttempts": window["connection_attempts"]},
        thresholds={"probedDstIps": cfg["min_unique_dst_ips"]},
    )]


def dos(window, cfg):
    """DoS/DDoS: many attempts to one destination on few ports. Fires on the
    window total OR on a burst inside a single second (1 s sub-windows, F05)."""
    attempts = window["connection_attempts"]
    peak = window["peak_attempts_per_second"]
    min_peak = cfg.get("min_attempts_per_second")
    if attempts < cfg["min_attempts_to_destination"] and (not min_peak or peak < min_peak):
        return []
    if window["unique_dst_ports"] > cfg["max_unique_dst_ports"]:
        return []
    thresholds = {"connectionAttempts": cfg["min_attempts_to_destination"]}
    if min_peak:
        thresholds["peakAttemptsPerSecond"] = min_peak
    return [raw_detection(
        "DOS_DDOS", "rule", "multiple", window["destination_ip"], [window["destination_ip"]], window,
        evidence={"connectionAttempts": attempts, "peakAttemptsPerSecond": peak,
                  "uniqueSrcIps": window["unique_src_ips"],
                  "uniqueDstPorts": window["unique_dst_ports"]},
        thresholds=thresholds,
    )]


RULES = {
    "port_scan": port_scan,
    "brute_force": brute_force,
    "connection_pattern": connection_pattern,
    "dos": dos,
}


def enabled_rules(rules_cfg, names):
    return [n for n in names if n in rules_cfg and rules_cfg[n].get("enabled", True)]


def apply_rules(window, rules_cfg, names):
    """Run the given rules on one window. A rule runs only on windows of its own size."""
    detections = []
    for name in enabled_rules(rules_cfg, names):
        cfg = rules_cfg[name]
        if cfg["window_seconds"] == window["window_seconds"]:
            detections.extend(RULES[name](window, cfg))
    return detections


def run_rules(flows, config):
    """Batch mode: all rules on a whole list of flows."""
    rules_cfg = config["rules"]
    detections = []
    for name in enabled_rules(rules_cfg, SOURCE_RULES):
        cfg = rules_cfg[name]
        for w in build_source_windows(flows, cfg["window_seconds"]):
            detections.extend(RULES[name](w, cfg))
    for name in enabled_rules(rules_cfg, DESTINATION_RULES):
        cfg = rules_cfg[name]
        for w in build_destination_windows(flows, cfg["window_seconds"]):
            detections.extend(RULES[name](w, cfg))
    return sorted(detections, key=lambda d: d["window_start_unix_us"])