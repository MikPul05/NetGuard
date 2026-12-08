import argparse
import csv
import json
import sys
import time

from common import (FRONTEND, LABELS, Report, api, compose, ensure_pcap, http_get, iso_now,
                    log, logs_since, psql, scalar, stack_up, stream_pcap, wait_until)

SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def read_labels():
    with open(LABELS, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def check_services(report):
    res = compose("ps", "-a", "--format", "json")
    raw = res.stdout.strip()
    items = json.loads(raw) if raw.startswith("[") else [json.loads(l) for l in raw.splitlines() if l]
    states = {}
    for c in items:
        states.setdefault(c["Service"], []).append(c)
    expected = ["kafka", "kafka-init", "kafka-ui", "db", "api", "consumer", "detector", "detector-dst", "frontend", "migrate"]
    bad = []
    for svc in expected:
        cs = states.get(svc, [])
        if svc in ("kafka-init", "migrate"):
            ok = bool(cs) and all(c["State"] == "exited" and c.get("ExitCode", 0) == 0 for c in cs)
        else:
            ok = bool(cs) and all(c["State"] == "running" and c.get("Health", "") in ("", "healthy") for c in cs)
        if not ok:
            bad.append(svc)
    consumers = len(states.get("consumer", []))
    detectors = len(states.get("detector", []))
    report.add("E2E-01", "All services start", "docker compose up -d --wait",
               "all services running/healthy, kafka-init and migrate exited 0",
               "OK" if not bad else f"problems: {', '.join(bad)}", not bad)
    report.add("E2E-02", "Consumer runs in multiple instances (NFR03)", "CONSUMER_REPLICAS from .env",
               ">= 2 consumer containers", f"{consumers} running", consumers >= 2)
    report.add("E2E-02b", "Detector runs in multiple instances (NFR03)", "DETECTOR_REPLICAS from .env",
               ">= 2 detector containers + detector-dst", f"{detectors} running", detectors >= 2)


def check_infra(report):
    status, body = api("/health")
    report.add("E2E-03", "API health", "GET /health", "200, database and kafka healthy",
               f"{status} {body}", status == 200 and isinstance(body, dict) and body.get("status") == "healthy")
    status, _ = http_get(FRONTEND + "/")
    report.add("E2E-04", "Dashboard served", f"GET {FRONTEND}/", "200", status, status == 200)
    status, body = http_get(FRONTEND + "/api/health")
    report.add("E2E-05", "Dashboard -> API proxy", "GET /api/health via frontend", "200",
               status, status == 200)
    res = compose("exec", "-T", "kafka", "/opt/kafka/bin/kafka-topics.sh",
                  "--bootstrap-server", "localhost:9092", "--list")
    topics = set(res.stdout.split())
    report.add("E2E-06", "Kafka topics exist", "kafka-topics.sh --list", "flows, detections",
               ", ".join(sorted(t for t in topics if not t.startswith("__"))),
               {"flows", "detections"} <= topics)


def run_pipeline(report, timeout):
    max_flow_id = int(scalar("SELECT COALESCE(MAX(id), 0) FROM flows") or 0)
    since = iso_now()
    pcap = ensure_pcap()
    published, out = stream_pcap(pcap)
    report.add("E2E-07", "PCAP import + publish to broker (F01, F02, F04)",
               f"netguard stream {pcap}", "flows extracted and published, 0 rejected",
               f"{published} published", published > 0 and "rejected lines: 0" in out)

    def persisted():
        n = int(scalar(f"SELECT COUNT(*) FROM flows WHERE id > {max_flow_id}") or 0)
        return n if n >= published else None

    t0 = time.monotonic()
    got = wait_until(persisted, timeout)
    n = int(scalar(f"SELECT COUNT(*) FROM flows WHERE id > {max_flow_id}") or 0)
    report.add("E2E-08", "Flows persisted in database (F10)", "after publish",
               f"{published} new rows in flows", f"{n} rows in {time.monotonic() - t0:.0f}s",
               bool(got))
    zero = int(scalar(f"SELECT COUNT(*) FROM flows WHERE id > {max_flow_id} "
                      f"AND (source_ip = '0.0.0.0' OR start_time_unix_us = 0)") or 0)
    report.add("E2E-09", "Persisted flows keep their values", "new rows in flows",
               "no rows with 0.0.0.0 / timestamp 0", f"{zero} broken rows", zero == 0)
    return since


def find_detection(label):
    start_us = int(float(label["start_unix_s"]) * 1_000_000)
    end_us = int(float(label["end_unix_s"]) * 1_000_000)
    cond = (f"d.type = '{label['attack_type']}' AND d.window_start_unix_us <= {end_us} "
            f"AND d.window_start_unix_us + d.window_seconds * 1000000 >= {start_us}")
    if label["attack_type"] == "DOS_DDOS":
        cond += f" AND a.destination_ip = '{label['destination_ip']}'"
    else:
        cond += f" AND a.source_ip = '{label['source_ip']}'"
    rows = psql(f"SELECT d.id FROM detections d JOIN alerts a ON a.id = d.alert_id WHERE {cond} LIMIT 1")
    return rows[0][0] if rows else None


def check_detections(report, timeout):
    labels = read_labels()
    found = {}

    def all_found():
        for lab in labels:
            if lab["attack_type"] not in found:
                det = find_detection(lab)
                if det:
                    found[lab["attack_type"]] = det
        return len(found) == len(labels)

    wait_until(all_found, timeout)
    for i, lab in enumerate(labels, start=1):
        det = found.get(lab["attack_type"])
        who = lab["destination_ip"] if lab["attack_type"] == "DOS_DDOS" else lab["source_ip"]
        report.add(f"E2E-1{i - 1}", f"Scenario detected: {lab['attack_type']} (F06, F07)",
                   f"labels.csv, {who}", "detection stored with matching type, host and window",
                   det or "not found", det is not None)
    return found


def check_api_details(report, found):
    det_id = found.get("PORT_SCAN") or next(iter(found.values()), None)
    if not det_id:
        report.add("E2E-20", "Detection details via API (F08, F09)", "no detection", "-", "skipped", False)
        return
    status, d = api(f"/detections/{det_id}")
    ok = (status == 200 and isinstance(d, dict) and d.get("severity") in SEVERITIES
          and 0 <= float(d.get("confidence", -1)) <= 1 and bool(d.get("explanation")))
    report.add("E2E-20", "Classification fields (F08)", f"GET /detections/{det_id}",
               "severity LOW..CRITICAL, confidence 0..1, explanation",
               f"{status} severity={d.get('severity') if isinstance(d, dict) else '-'} "
               f"confidence={d.get('confidence') if isinstance(d, dict) else '-'}", ok)
    status, ev = api(f"/detections/{det_id}/evidence")
    report.add("E2E-21", "Explainability (F09)", f"GET /detections/{det_id}/evidence",
               "evidence and thresholds present",
               f"{status} evidence={ev.get('evidence') if isinstance(ev, dict) else ev}",
               status == 200 and isinstance(ev, dict) and bool(ev.get("evidence")) and bool(ev.get("thresholds")))
    status, tr = api(f"/detections/{det_id}/trace")
    count = tr.get("contributingFlowCount", 0) if isinstance(tr, dict) else 0
    report.add("E2E-22", "Traceability input -> detection (F15)", f"GET /detections/{det_id}/trace",
               "> 0 contributing flows", f"{status} {count} flows", status == 200 and count > 0)
    status, al = api("/alerts?type=PORT_SCAN&severity=&size=5")
    total = al.get("total", 0) if isinstance(al, dict) else 0
    report.add("E2E-23", "History filtering (F13)", "GET /alerts?type=PORT_SCAN",
               "only PORT_SCAN alerts, total > 0",
               f"{status} total={total}",
               status == 200 and total > 0 and all(a["type"] == "PORT_SCAN" for a in al.get("alerts", [])))


def check_quality(report):
    res = compose("run", "--rm", "-T", "netguard", "evaluate",
                  "stream/test_attacks.flows.jsonl",
                  "/app/detection_engine/sample_data/labels.csv", check=False)
    out = res.stdout
    metrics = {}
    for line in out.splitlines():
        cols = line.split()
        if cols and cols[0] in ("rule", "statistical", "combined") and len(cols) == 10:
            metrics[cols[0]] = dict(zip(["TP", "FP", "FN", "TN", "precision", "recall", "F1", "FPR", "FNR"], cols[1:]))
    for name, m in metrics.items():
        report.add(f"E2E-3{['rule', 'statistical', 'combined'].index(name)}",
                   f"Detection quality: {name}", "evaluate.py on test_attacks.pcap",
                   "metrics computed",
                   f"P={m['precision']} R={m['recall']} F1={m['F1']} FPR={m['FPR']} FNR={m['FNR']}", None)
    if not metrics:
        report.add("E2E-30", "Detection quality", "evaluate.py", "metrics computed", out[-200:], False)


def check_logs(report, since):
    bad = []
    for svc in ["api", "consumer", "detector"]:
        text = logs_since(svc, since)
        hits = [l for l in text.splitlines() if "Traceback" in l or " ERROR " in l or "Database error" in l]
        if hits:
            bad.append(f"{svc}: {hits[0].strip()[:120]}")
    report.add("E2E-40", "No errors in service logs (NFR08)", "logs during the test",
               "no tracebacks / errors", "clean" if not bad else "; ".join(bad), not bad)


def main():
    parser = argparse.ArgumentParser(description="NetGuard end-to-end system test")
    parser.add_argument("--no-reset", action="store_true",
                        help="keep existing data (default: docker compose down -v before the test)")
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()

    report = Report("e2e", "NetGuard - System test (end-to-end)")
    if args.no_reset:
        report.note("Run with --no-reset: database and Kafka contained data from earlier runs.")
    else:
        log("This test wipes the local database and Kafka data (docker compose down -v).")
    try:
        stack_up(fresh=not args.no_reset)
        if args.no_reset:
            compose("restart", "detector", "detector-dst")
        check_services(report)
        check_infra(report)
        since = run_pipeline(report, args.timeout)
        found = check_detections(report, args.timeout)
        check_api_details(report, found)
        check_quality(report)
        check_logs(report, since)
    except Exception as e:
        report.add("E2E-99", "Test run", "-", "completes", f"aborted: {e}", False)
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
