from conftest import T0, SEC, make_flow
from windows import build_destination_windows, build_source_windows, is_probe, window_start


def test_window_start_is_aligned():
    assert window_start(T0 + 12 * SEC + 5, 10) == T0 + 10 * SEC
    assert window_start(T0 + 59 * SEC, 60) == T0
    assert window_start(T0 + 60 * SEC, 60) == T0 + 60 * SEC


def test_source_window_features():
    flows = [make_flow(dst="10.0.0.2", dport=22, t=1, size=100),
             make_flow(dst="10.0.0.2", dport=22, t=2, size=100),
             make_flow(dst="10.0.0.3", dport=80, t=3, size=50)]
    [w] = build_source_windows(flows, 10)
    assert w["connection_attempts"] == 3
    assert w["unique_dst_ports"] == 2
    assert w["unique_dst_ips"] == 2
    assert w["byte_count"] == 250
    assert w["service_attempts"] == {"10.0.0.2:22": 2, "10.0.0.3:80": 1}


def test_flows_split_into_separate_windows():
    flows = [make_flow(t=9.9), make_flow(t=10.0)]
    ws = build_source_windows(flows, 10)
    assert [w["window_start_unix_us"] for w in ws] == [T0, T0 + 10 * SEC]


def test_only_connection_attempts_are_counted():
    reply = make_flow(src="10.0.0.2", dst="10.0.0.1", syn=1, ack=1, packets=1)  # SYN-ACK from the server
    assert build_source_windows([reply], 10) == []


def test_probe_means_unanswered_attempt():
    assert is_probe(make_flow(packets=1, ack=0))
    assert not is_probe(make_flow(packets=3))           # handshake completed
    assert not is_probe(make_flow(proto=17, packets=1))  # UDP


def test_probed_hosts_counted_per_port():
    flows = [make_flow(dst=f"10.1.0.{i}", dport=445, packets=1, ack=0, t=i * 0.1) for i in range(5)]
    flows += [make_flow(dst=f"10.2.0.{i}", dport=80, t=i * 0.1) for i in range(8)]  # normal clients
    [w] = build_source_windows(flows, 10)
    assert w["max_probed_ips_same_port"] == 5
    assert w["probed_port"] == 445


def test_destination_window_peak_per_second():
    flows = [make_flow(src=f"172.16.0.{i}", dst="10.0.0.9", t=2 + i / 100) for i in range(30)]
    flows += [make_flow(src="172.16.1.1", dst="10.0.0.9", t=5)]
    [w] = build_destination_windows(flows, 10)
    assert w["connection_attempts"] == 31
    assert w["unique_src_ips"] == 31
    assert w["peak_attempts_per_second"] == 30