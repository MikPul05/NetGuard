from conftest import make_flow
from rules import apply_rules, run_rules, SOURCE_RULES
from windows import build_source_windows


def types(dets):
    return sorted(d["type"] for d in dets)


def port_scan_flows(n):
    return [make_flow(src="192.168.1.66", dst="10.0.0.20", dport=1000 + p, packets=1, ack=0, t=p * 0.05)
            for p in range(n)]


def test_port_scan_threshold(config):
    assert types(run_rules(port_scan_flows(19), config)) == []
    dets = run_rules(port_scan_flows(20), config)
    assert types(dets) == ["PORT_SCAN"]
    d = dets[0]
    assert d["source_ip"] == "192.168.1.66" and d["destination_ip"] == "10.0.0.20"
    assert d["evidence"]["uniqueDstPorts"] == 20
    assert d["score"] == 1.0


def test_brute_force_only_on_watched_ports(config):
    ssh = [make_flow(src="192.168.1.77", dst="10.0.0.5", dport=22, t=i) for i in range(10)]
    web = [make_flow(src="192.168.1.77", dst="10.0.0.5", dport=8080, t=i) for i in range(30)]
    assert types(run_rules(ssh, config)) == ["BRUTE_FORCE"]
    assert types(run_rules(web, config)) == []


def test_brute_force_uses_60s_window(config):
    flows = [make_flow(src="192.168.1.77", dst="10.0.0.5", dport=22, t=i * 5) for i in range(12)]  # 1 per 5 s
    dets = run_rules(flows, config)
    assert types(dets) == ["BRUTE_FORCE"]
    assert dets[0]["window_seconds"] == 60


def test_connection_pattern_sweep(config):
    sweep = [make_flow(src="192.168.1.88", dst=f"10.0.1.{i}", dport=445, packets=1, ack=0, t=i * 0.1)
             for i in range(25)]
    dets = run_rules(sweep, config)
    assert types(dets) == ["SUSPICIOUS_CONNECTION_PATTERN"]
    assert dets[0]["evidence"]["probedDstIps"] == 25
    assert dets[0]["evidence"]["destinationPort"] == 445


def test_connection_pattern_ignores_normal_clients(config):
    # a busy but normal client: many hosts, handshakes completed
    flows = [make_flow(src="10.10.0.1", dst=f"10.20.0.{i}", dport=443, t=i * 0.1) for i in range(60)]
    assert types(run_rules(flows, config)) == []


def dos_flows(n, spread_seconds, dst="10.0.0.1", ports=(80,)):
    return [make_flow(src=f"172.16.{i // 250}.{i % 250}", dst=dst, dport=ports[i % len(ports)],
                      packets=1, ack=0, t=i * spread_seconds / n) for i in range(n)]


def test_dos_total_in_window(config):
    config["rules"]["dos"]["min_attempts_per_second"] = 0  # only the 10 s total
    assert types(run_rules(dos_flows(99, 9), config)) == []
    assert types(run_rules(dos_flows(100, 9), config)) == ["DOS_DDOS"]


def test_dos_burst_in_one_second(config):
    # 60 attempts in 0.5 s: below the 10 s total (100) but above the 1 s burst limit (50)
    dets = run_rules(dos_flows(60, 0.5), config)
    assert types(dets) == ["DOS_DDOS"]
    assert dets[0]["evidence"]["peakAttemptsPerSecond"] == 60
    config["rules"]["dos"]["min_attempts_per_second"] = 0
    assert types(run_rules(dos_flows(60, 0.5), config)) == []


def test_dos_not_reported_when_many_ports(config):
    flows = dos_flows(200, 5, ports=tuple(range(1, 11)))  # 10 ports > max_unique_dst_ports (5)
    assert "DOS_DDOS" not in types(run_rules(flows, config))


def test_disabled_rule(config):
    config["rules"]["port_scan"]["enabled"] = False
    assert types(run_rules(port_scan_flows(50), config)) == []


def test_missing_rule_section_is_skipped(config):
    del config["rules"]["connection_pattern"]
    sweep = [make_flow(src="192.168.1.88", dst=f"10.0.1.{i}", dport=445, packets=1, ack=0) for i in range(25)]
    assert types(run_rules(sweep, config)) == []


def test_apply_rules_respects_window_size(config):
    flows = [make_flow(src="192.168.1.77", dst="10.0.0.5", dport=22, t=i * 0.4) for i in range(20)]
    [w10] = build_source_windows(flows, 10)
    [w60] = build_source_windows(flows, 60)
    assert types(apply_rules(w10, config["rules"], SOURCE_RULES)) == []  # brute force is a 60 s rule
    assert types(apply_rules(w60, config["rules"], SOURCE_RULES)) == ["BRUTE_FORCE"]