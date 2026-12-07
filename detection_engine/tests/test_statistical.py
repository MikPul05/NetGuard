from conftest import SEC, T0, make_flow
from statistical import build_baseline, classify, run_statistical, score_window
from windows import build_source_windows


def normal_traffic(seconds, hosts=10, per_window=3):
    """Every host makes `per_window` connections to different servers every 10 s."""
    flows = []
    for w in range(seconds // 10):
        for h in range(hosts):
            for k in range(per_window):
                flows.append(make_flow(src=f"192.168.1.{h}", dst=f"10.0.0.{k + (w + h) % 3}", dport=443,
                                       t=w * 10 + h * 0.1 + k, size=200))
    return flows


def test_baseline_uses_first_period_and_min_std(config):
    cfg = config["statistical"]
    windows = build_source_windows(normal_traffic(60), 10)
    baseline = build_baseline(windows, cfg)
    assert baseline["connection_attempts"]["mean"] == 3
    assert baseline["connection_attempts"]["std"] == cfg["min_std"]  # real std is 0 -> clamped


def test_spike_detected_and_classified(config):
    flows = normal_traffic(60)
    flows += [make_flow(src="192.168.1.5", dst="10.0.0.1", dport=443, t=45 + i * 0.05, size=200)
              for i in range(40)]
    dets = run_statistical(flows, config)
    assert len(dets) == 1
    d = dets[0]
    assert d["type"] == "ABNORMAL_TRAFFIC"
    assert d["source_ip"] == "192.168.1.5"
    assert d["evidence"]["zScoreFeature"] == "connectionAttempts"
    assert d["evidence"]["zScore"] > config["statistical"]["z_threshold"]
    assert d["score"] == round(d["evidence"]["zScore"] / config["statistical"]["z_threshold"], 2)


def test_training_windows_not_scored(config):
    flows = normal_traffic(60)
    # spike inside the first 30 s (baseline period) is training data, not a detection
    flows += [make_flow(src="192.168.1.5", dst="10.0.0.1", t=5 + i * 0.05) for i in range(40)]
    assert all(d["window_start_unix_us"] >= T0 + 30 * SEC for d in run_statistical(flows, config))


def test_classification_priority():
    z = {"connection_attempts": 10.0, "unique_dst_ips": 4.0, "byte_count": 50.0}
    assert classify(z, ["connection_attempts", "unique_dst_ips", "byte_count"]) == \
        ("SUSPICIOUS_CONNECTION_PATTERN", "unique_dst_ips")
    assert classify(z, ["connection_attempts", "byte_count"]) == ("ABNORMAL_TRAFFIC", "connection_attempts")
    assert classify(z, ["byte_count"]) == ("UNKNOWN_ANOMALY", "byte_count")


def test_only_increases_are_anomalies(config):
    cfg = config["statistical"]
    windows = build_source_windows(normal_traffic(60, per_window=10), 10)
    baseline = build_baseline(windows, cfg)
    quiet = build_source_windows([make_flow(src="192.168.1.1", t=50)], 10)[0]
    assert score_window(quiet, baseline, cfg) is None


def test_disabled(config):
    config["statistical"]["enabled"] = False
    assert run_statistical(normal_traffic(60), config) == []