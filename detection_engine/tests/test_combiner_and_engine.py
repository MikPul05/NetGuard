import csv

from conftest import SAMPLE_FLOWS, SAMPLE_LABELS
from combiner import build_output, combine
from engine import detect
from flow_reader import read_flows


def det(type_, method, src, dst, start=0, seconds=10, dst_ips=None):
    return {"type": type_, "methods": [method], "source_ip": src, "destination_ip": dst,
            "destination_ips": dst_ips or [dst], "window_start_unix_us": start, "window_seconds": seconds,
            "evidence": {"x": 1}, "thresholds": {"x": 1}, "score": 1.0, "statistical_evidence": None}


def test_rule_and_stat_for_same_activity_are_merged():
    r = det("PORT_SCAN", "rule", "1.1.1.1", "2.2.2.2")
    s = det("SUSPICIOUS_CONNECTION_PATTERN", "statistical", "1.1.1.1", "2.2.2.2")
    [c] = combine([r], [s])
    assert c["type"] == "PORT_SCAN"
    assert c["methods"] == ["rule", "statistical"]
    assert c["statistical_evidence"] == s["evidence"]


def test_dos_matched_by_destination():
    r = det("DOS_DDOS", "rule", "multiple", "10.0.0.1")
    s = det("ABNORMAL_TRAFFIC", "statistical", "172.16.0.5", "10.0.0.1")
    assert len(combine([r], [s])) == 1


def test_different_hosts_or_times_not_merged():
    r = det("PORT_SCAN", "rule", "1.1.1.1", "2.2.2.2", start=0)
    other_host = det("ABNORMAL_TRAFFIC", "statistical", "3.3.3.3", "2.2.2.2", start=0)
    later = det("ABNORMAL_TRAFFIC", "statistical", "1.1.1.1", "2.2.2.2", start=10_000_000)
    assert len(combine([r], [other_host, later])) == 3


def test_output_format():
    [rec] = build_output([det("PORT_SCAN", "rule", "1.1.1.1", "2.2.2.2", start=1_760_000_000_000_000)], "f.jsonl")
    assert rec["detectionId"] == "d-00001"
    assert rec["timestamp"] == "2025-10-09T08:53:20Z"
    for key in ("type", "sourceIp", "destinationIp", "windowSeconds", "detectionMethods", "score",
                "evidence", "thresholds"):
        assert key in rec


def test_sample_capture_every_labelled_attack_detected(config):
    flows, bad = read_flows(SAMPLE_FLOWS)
    assert bad == 0
    found = {d["type"] for d in detect(flows, config)["combined"]}
    with open(SAMPLE_LABELS, encoding="utf-8") as f:
        labelled = {row["attack_type"] for row in csv.DictReader(f)}
    assert labelled <= found


def test_rule_method_alone_covers_four_required_types(config):
    flows, _ = read_flows(SAMPLE_FLOWS)
    rule_types = {d["type"] for d in detect(flows, config)["rule"]}
    assert {"PORT_SCAN", "BRUTE_FORCE", "DOS_DDOS", "SUSPICIOUS_CONNECTION_PATTERN"} <= rule_types