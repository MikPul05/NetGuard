import argparse
import re
import sys
import time
from collections import Counter

from common import (Report, compose, ensure_pcap, group_assignment, group_lag, log, logs_since, iso_now,
                    stack_up, stream_pcap, wait_until)

DETECTION_LINE = re.compile(r"DETECTION (\S+) (\S+) -> (\S+) .*id=(\S+)")
RUN_LINE = re.compile(r"^(\S+)\s+\|.*run: (\d+) new flows")
GROUPS = ("netguard-detector", "netguard-detector-dst")


def all_lag():
    lags = [group_lag(g) for g in GROUPS]
    return None if any(l is None for l in lags) else max(lags)


def run_with(replicas, pcap, timeout):
    log(f"Detector instances: {replicas}")
    compose("up", "-d", "--wait", "--scale", f"detector={replicas}", "detector", "detector-dst", timeout=300)
    compose("restart", "detector", "detector-dst", timeout=300)
    wait_until(lambda: sum(group_assignment("netguard-detector").values()) == 3
               and len(group_assignment("netguard-detector")) == replicas, 90, 3)
    members = list(group_assignment("netguard-detector").values())
    since = iso_now()
    published, _ = stream_pcap(pcap)
    wait_until(lambda: all_lag() == 0, timeout, 3)
    time.sleep(12)
    text = logs_since("detector", since) + logs_since("detector-dst", since)
    detections = {}
    flows_per_instance = Counter()
    for line in text.splitlines():
        m = DETECTION_LINE.search(line)
        if m:
            detections[m.group(4)] = (m.group(1), m.group(2), m.group(3))
        r = RUN_LINE.search(line)
        if r and r.group(1).startswith("detector-") and not r.group(1).startswith("detector-dst"):
            flows_per_instance[r.group(1)] += int(r.group(2))
    return {"published": published, "detections": detections, "partitions": members,
            "flows_per_instance": dict(flows_per_instance)}


def main():
    parser = argparse.ArgumentParser(description="NetGuard scalability test (TC-24, NFR03)")
    parser.add_argument("--instances", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    report = Report("scaling", f"NetGuard - Scalability test: 1 vs {args.instances} detector instances (TC-24)")
    stack_up()
    pcap = ensure_pcap()
    try:
        single = run_with(1, pcap, args.timeout)
        multi = run_with(args.instances, pcap, args.timeout)
    finally:
        compose("up", "-d", "--wait", timeout=300)

    report.add("SCL-01", "Work is distributed across instances (NFR03)",
               f"{args.instances} instances in consumer group netguard-detector, 3 partitions",
               "every instance owns partitions and processes flows",
               f"partitions per instance {multi['partitions']}, flows per instance {multi['flows_per_instance']}",
               len(multi["partitions"]) == args.instances and all(p > 0 for p in multi["partitions"])
               and len(multi["flows_per_instance"]) == args.instances
               and all(v > 0 for v in multi["flows_per_instance"].values()))

    a, b = single["detections"], multi["detections"]
    only_single = {k: v for k, v in a.items() if k not in b}
    only_multi = {k: v for k, v in b.items() if k not in a}
    by_type = lambda d: dict(Counter(v[0] for v in d.values()))
    report.add("SCL-02", f"Same detections with 1 and {args.instances} instances (TC-24)",
               f"{pcap} replayed once per configuration, detectors restarted before each run",
               "identical set of detection IDs",
               f"1 instance: {len(a)} {by_type(a)}; {args.instances} instances: {len(b)} {by_type(b)}; "
               f"only with 1: {by_type(only_single)}; only with {args.instances}: {by_type(only_multi)}",
               bool(a) and not only_single and not only_multi)

    rule_types = {"PORT_SCAN", "BRUTE_FORCE", "DOS_DDOS"}
    ra = {k for k, v in a.items() if v[0] in rule_types}
    rb = {k for k, v in b.items() if v[0] in rule_types}
    report.add("SCL-03", "Same rule-based detections (deterministic rules)", "subset of SCL-02",
               "identical", f"1 instance: {len(ra)}, {args.instances} instances: {len(rb)}, "
               f"common: {len(ra & rb)}", bool(ra) and ra == rb)
    if only_single or only_multi:
        report.note("Differences in statistical detections are expected if each instance learns its z-score "
                    "baseline only from the sources of its own partitions.")
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
