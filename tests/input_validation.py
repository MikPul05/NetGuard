import argparse
import json
import os
import shutil
import subprocess
import sys
import time

from common import (skip_persist_backlog, DATA, Report, compose, ensure_pcap, group_lag, log, logs_since, iso_now, scalar,
                    service_containers, stack_up, tool, wait_until)

BAD_DIR = DATA / "badinput"
PROCESSING = ["detector", "detector-dst", "consumer", "api"]


def restart_counts():
    counts = {}
    for svc in PROCESSING:
        for cid in service_containers(svc):
            res = subprocess.run(["docker", "inspect", "-f", "{{.RestartCount}} {{.State.Running}}", cid],
                                 capture_output=True, text=True)
            parts = res.stdout.split()
            counts[cid] = (int(parts[0]), parts[1] == "true") if len(parts) == 2 else (None, False)
    return counts


def components_ok(before):
    after = restart_counts()
    problems = [cid[:12] for cid, (n, running) in after.items()
                if not running or (cid in before and n != before[cid][0])]
    return not problems, problems


def make_bad_captures(pcap):
    BAD_DIR.mkdir(exist_ok=True)
    src = (DATA / pcap).read_bytes()
    files = {
        "empty": b"",
        "truncated_header": src[:100],
        "truncated_mid": src[:50_000],
        "random": os.urandom(4096),
        "text": b"this is not a capture\n",
    }
    for name, content in files.items():
        (BAD_DIR / f"{name}.pcap").write_bytes(content)
    return list(files) + ["missing"]


def extract(name):
    out = BAD_DIR / f"{name}.flows.jsonl"
    out.unlink(missing_ok=True)
    res = compose("run", "--rm", "-T", "netguard", "extract", f"badinput/{name}.pcap",
                  f"badinput/{name}.flows.jsonl", check=False, timeout=120)
    text = (res.stdout + res.stderr)
    error = next((l.strip() for l in text.splitlines() if "rror" in l or "not found" in l), "")
    error = error.split("file: ", 1)[1] if error.startswith("Enter the path") and "file: " in error else error
    return res.returncode, out.exists(), error


def flow_event(**overrides):
    flow = {"source_ip": "198.18.0.1", "destination_ip": "198.18.0.2", "source_port": 40000,
            "destination_port": 80, "protocol": 6, "start_time_unix_us": 1760000000000000,
            "duration_us": 1000, "packet_count": 3, "byte_count": 180, "vlan_ids": [],
            "icmpv6": None, "tcp_flag_counts": {"syn": 1, "ack": 2, "fin": 0, "rst": 0}}
    flow.update(overrides)
    return {"schema_version": 1, "event_type": "netguard.normalized_flow", "flow": flow}


def publish_lines(name, lines):
    path = BAD_DIR / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = compose("run", "--rm", "-T", "netguard", "publish", f"badinput/{name}", check=False)
    text = res.stdout + res.stderr
    published = rejected = None
    for line in text.splitlines():
        if line.startswith("Published "):
            published = int(line.split()[1])
            rejected = int(line.split("rejected lines:")[1].split(",")[0])
    return published, rejected


def test_captures(report, pcap):
    for name in make_bad_captures(pcap):
        rc, out_exists, error = extract(name)
        report.add(f"IV-{name}", f"Importer rejects {name.replace('_', ' ')} capture (TC-02, F01)",
                   f"netguard extract badinput/{name}.pcap",
                   "non-zero exit, clear error, no output file",
                   f"exit={rc}, output={'yes' if out_exists else 'no'}, error='{error[:90]}'",
                   rc != 0 and not out_exists and bool(error))
    rc, out_exists, _ = extract_valid(pcap)
    report.add("IV-valid", "Importer accepts a valid capture (TC-01)", f"netguard extract {pcap}",
               "exit 0, flows written", f"exit={rc}, output={'yes' if out_exists else 'no'}",
               rc == 0 and out_exists)


def extract_valid(pcap):
    shutil.copy(DATA / pcap, BAD_DIR / "valid.pcap")
    return extract("valid")


def test_flow_files(report, before):
    structural = [
        "{not json",
        json.dumps({"schema_version": 2, "flow": flow_event()["flow"]}),
        json.dumps({"schema_version": 1, "event_type": "netguard.normalized_flow"}),
        json.dumps({"schema_version": 1, "flow": {"source_ip": "198.18.0.1"}}),
        json.dumps([1, 2, 3]),
    ]
    published, rejected = publish_lines("structural.jsonl", structural)
    report.add("IV-flow-structure", "Malformed flow records rejected (TC-02)",
               f"{len(structural)} lines: broken JSON, wrong schema_version, missing flow, "
               "missing start time, JSON array", f"0 published, {len(structural)} rejected",
               f"published={published}, rejected={rejected}",
               published == 0 and rejected == len(structural))

    marker = "198.18.255.254"
    semantic = [
        flow_event(source_ip="999.1.1.1", destination_ip=marker),
        flow_event(destination_ip=marker, destination_port=70000),
        flow_event(destination_ip=marker, byte_count=-5),
        flow_event(destination_ip=marker, protocol="tcp"),
        flow_event(destination_ip=marker, packet_count=0),
    ]
    before_rows = int(scalar(f"SELECT COUNT(*) FROM flows WHERE destination_ip = '{marker}'") or 0)
    published, rejected = publish_lines("semantic.jsonl", [json.dumps(e) for e in semantic])
    drained = wait_until(lambda: group_lag("netguard-persistence-group", "flows") == 0, 120, 2)
    time.sleep(2)
    stored = int(scalar(f"SELECT COUNT(*) FROM flows WHERE destination_ip = '{marker}'") or 0) - before_rows
    report.add("IV-flow-values", "Flow records with invalid values rejected (TC-02)",
               f"{len(semantic)} flows: IP 999.1.1.1, port 70000, negative bytes, protocol 'tcp', 0 packets",
               f"{len(semantic)} rejected, nothing stored",
               f"published={published}, rejected={rejected}, stored in DB={stored}",
               rejected == len(semantic) and stored == 0 and bool(drained),
               ("" if stored == 0 else "values are not validated before publishing/persisting")
               + ("" if drained else "; consumers did not catch up, DB check not reliable"))
    ok, problems = components_ok(before)
    report.add("IV-flow-survive", "Components keep running after bad flows (TC-02)",
               "restart count and state of detector, consumer, api", "no restarts, all running",
               "ok" if ok else f"restarted/stopped: {', '.join(problems)}", ok)


def test_broker_garbage(report, before):
    since = iso_now()
    started = scalar("SELECT now()")
    marker = "203.0.113.250"
    flows_garbage = ["\x00\x01binary", "{\"schema_version\": 1, \"flow\": 5}", "null", "[]", "{\"a\": 1}"]
    det_garbage = [
        "not json at all",
        json.dumps({"type": "PORT_SCAN", "sourceIp": marker, "destinationIp": marker}),
        json.dumps({"detectionId": None, "sourceIp": marker}),
        json.dumps([{"detectionId": "x"}]),
    ]
    compose(*tool("/tests/tools/kafka_produce.py", "flows"), input_text="\n".join(flows_garbage) + "\n")
    compose(*tool("/tests/tools/kafka_produce.py", "detections"), input_text="\n".join(det_garbage) + "\n")
    wait_until(lambda: group_lag("netguard-persistence-group", "detections") == 0, 60, 2)
    wait_until(lambda: (group_lag("netguard-detector") or 0) == 0, 60, 2)
    time.sleep(5)
    stored = int(scalar(f"SELECT COUNT(*) FROM alerts WHERE source_ip = '{marker}' "
                        f"AND created_at >= '{started}'") or 0)
    det_log = logs_since("detector", since) + logs_since("detector-dst", since)
    con_log = logs_since("consumer", since)
    rejected_logged = " rejected" in det_log
    consumer_logged = "malformed" in con_log.lower() or "error" in con_log.lower()
    report.add("IV-broker-store", "Garbage messages on the broker are not stored (TC-02)",
               f"{len(flows_garbage)} junk messages to 'flows', {len(det_garbage)} to 'detections'",
               "no alert/detection created from junk", f"{stored} alert(s) created", stored == 0,
               "" if stored == 0 else "consumer.py stores detections without required fields")
    det_comment = "" if rejected_logged else "detector only counts rejects in its next 'run:' line; junk alone is never logged"
    report.add("IV-broker-logged", "Rejected messages are logged (TC-02, NFR08)", "logs after the junk messages",
               "detector and consumer log the rejection",
               f"detector logs rejects: {rejected_logged}, consumer logs skip/error: {consumer_logged}",
               rejected_logged and consumer_logged, det_comment)
    ok, problems = components_ok(before)
    report.add("IV-broker-survive", "Components keep running after junk messages (TC-02)",
               "restart count and state of detector, consumer, api", "no restarts, all running",
               "ok" if ok else f"restarted/stopped: {', '.join(problems)}", ok)


def main():
    parser = argparse.ArgumentParser(description="NetGuard input validation tests (TC-02)")
    parser.parse_args()
    report = Report("input-validation", "NetGuard - Input validation tests (TC-02)")
    stack_up()
    pcap = ensure_pcap()
    skipped = skip_persist_backlog()
    if skipped:
        report.note(f"Entry condition: {skipped} unpersisted flows from an earlier load test were skipped "
                    "(persistence consumer offsets moved to the end of the 'flows' topic).")
    before = restart_counts()
    for name, step in [("captures", lambda: test_captures(report, pcap)),
                       ("flow files", lambda: test_flow_files(report, before)),
                       ("broker garbage", lambda: test_broker_garbage(report, before))]:
        try:
            step()
        except Exception as e:
            report.add("IV-ERR", name, "-", "completes", f"aborted: {e}", False)
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
