import argparse
import json
import subprocess
import sys
import time
import uuid

from common import (skip_persist_backlog, DATA, Report, api, compose, ensure_pcap, group_assignment, group_lag, log, logs_since,
                    iso_now, publish_file, scalar, service_containers, stack_up, stream_pcap,
                    tool, wait_until)

FLOWS_FILE = DATA / "stream" / "test_attacks.flows.jsonl"
DETECTOR_GROUPS = ("netguard-detector", "netguard-detector-dst")


def detector_lag():
    lags = [group_lag(g) for g in DETECTOR_GROUPS]
    return None if any(l is None for l in lags) else max(lags)
PERSIST_GROUP = "netguard-persistence-group"


def flow_count():
    return int(scalar("SELECT COUNT(*) FROM flows") or 0)


def persisted_after(before, expected, timeout):
    t0 = time.monotonic()
    got = wait_until(lambda: flow_count() - before >= expected, timeout)
    return bool(got), flow_count() - before, time.monotonic() - t0


def running(service):
    res = compose("ps", "--status", "running", "-q", service, check=False)
    return len(res.stdout.split())


def r1_consumer_instance_killed(report, pcap, timeout):
    ids = service_containers("consumer")
    if len(ids) < 2:
        report.add("RES-01", "Consumer instance failure", "needs >= 2 consumers", "-",
                   f"{len(ids)} consumer(s)", False, "set CONSUMER_REPLICAS >= 2")
        return
    victim = ids[0]
    subprocess.run(["docker", "kill", victim], capture_output=True)
    log(f"Killed consumer container {victim[:12]}")
    before = flow_count()
    published, _ = stream_pcap(pcap)
    ok, n, secs = persisted_after(before, published, timeout)
    status, _ = api("/health")
    report.add("RES-01", "One consumer instance killed (NFR03, NFR04)",
               "docker kill 1 of 2 consumers, then publish PCAP",
               f"remaining instance persists all {published} flows, API up",
               f"{n}/{published} flows in {secs:.0f}s, API {status}", ok and status == 200)
    compose("up", "-d", "--wait", "consumer", timeout=300)


def r1b_detector_instance_killed(report, pcap, timeout):
    ids = service_containers("detector")
    if len(ids) < 2:
        report.add("RES-08", "Detector instance failure", "needs >= 2 detector instances", "-",
                   f"{len(ids)} detector(s)", False, "set DETECTOR_REPLICAS >= 2")
        return
    victim = ids[0]
    subprocess.run(["docker", "kill", victim], capture_output=True)
    log(f"Killed detector container {victim[:12]}")
    stream_pcap(pcap)
    taken_over = wait_until(lambda: (lambda m: len(m) == 1 and sum(m.values()) == 3)(
        group_assignment("netguard-detector")), timeout, 3)
    drained = wait_until(lambda: detector_lag() == 0, timeout, 3)
    members = group_assignment("netguard-detector")
    report.add("RES-08", "One detector instance killed (NFR03, NFR04)",
               "docker kill 1 of 2 detector instances, then publish PCAP",
               "surviving instance takes over all 3 partitions and processes the backlog",
               f"partitions per instance: {list(members.values())}, lag={detector_lag()}",
               bool(taken_over) and bool(drained))
    compose("up", "-d", "--wait", "detector", timeout=300)


def r2_detector_down(report, pcap, timeout):
    compose("stop", "detector", "detector-dst")
    before = flow_count()
    published, _ = stream_pcap(pcap)
    ok, n, secs = persisted_after(before, published, timeout)
    status, _ = api("/health")
    report.add("RES-02", "Detection down - rest of platform keeps working (NFR04)",
               "docker compose stop detector detector-dst, publish PCAP",
               "flows persisted, API healthy", f"{n}/{published} flows, API {status}",
               ok and status == 200)
    lag_down = detector_lag()
    since = iso_now()
    compose("start", "detector", "detector-dst")
    caught_up = wait_until(lambda: detector_lag() == 0, timeout, 3)
    det = wait_until(lambda: "DETECTION" in logs_since("detector", since), timeout, 3)
    report.add("RES-03", "Detector restart catches up on backlog (NFR04)",
               f"backlog of {lag_down} flows while stopped, then start",
               "consumer lag returns to 0 and detections are emitted",
               f"lag={detector_lag()}, detections after restart: {'yes' if det else 'no'}",
               bool(caught_up) and bool(det))


def r3_kafka_restart(report, pcap, timeout):
    compose("restart", "kafka", timeout=300)
    wait_until(lambda: "healthy" in compose("ps", "kafka", check=False).stdout, 120, 3)
    time.sleep(5)
    before = flow_count()
    try:
        published, _ = stream_pcap(pcap)
    except RuntimeError as e:
        report.add("RES-04", "Broker restart (NFR04)", "docker compose restart kafka",
                   "clients reconnect, flows persisted", f"publish failed: {e}", False)
        return
    ok, n, secs = persisted_after(before, published, timeout)
    lag_ok = wait_until(lambda: detector_lag() == 0, timeout, 3)
    report.add("RES-04", "Broker restart (NFR04)", "docker compose restart kafka, publish PCAP",
               "consumers and detector reconnect, all flows processed",
               f"{n}/{published} flows persisted in {secs:.0f}s, detector lag={detector_lag()}",
               ok and bool(lag_ok))


def r4_db_restart(report, pcap, timeout):
    compose("restart", "db", timeout=300)
    wait_until(lambda: "healthy" in compose("ps", "db", check=False).stdout, 120, 3)
    before = flow_count()
    published, _ = stream_pcap(pcap)
    ok, n, secs = persisted_after(before, published, timeout)
    status, _ = api("/health")
    report.add("RES-05", "Database restart (NFR04)", "docker compose restart db, publish PCAP",
               "consumers reconnect, all flows persisted, API healthy",
               f"{n}/{published} flows persisted, API {status}", ok and status == 200,
               "" if ok else "see consumer logs")


def r5_duplicate_detection(report, timeout):
    det_id = f"test-dup-{uuid.uuid4().hex[:12]}"
    started = scalar("SELECT now()")
    record = {
        "detectionId": det_id,
        "timestamp": iso_now(),
        "type": "PORT_SCAN",
        "sourceIp": "198.51.100.7",
        "destinationIp": "198.51.100.8",
        "windowStartUnixUs": int(time.time()) * 1_000_000,
        "windowSeconds": 10,
        "detectionMethods": ["rule"],
        "score": 1.5,
        "evidence": {"uniqueDstPorts": 30, "connectionAttempts": 30},
        "thresholds": {"uniqueDstPorts": 20},
        "input": {"file": "resilience-test"},
    }
    compose(*tool("/tests/tools/kafka_produce.py", "detections", "--repeat", "2", "--key", record["sourceIp"]),
            input_text=json.dumps(record) + "\n")
    q_det = f"SELECT COUNT(*) FROM detections WHERE id = '{det_id}'"
    q_alert = ("SELECT COUNT(*) FROM alerts WHERE source_ip = '198.51.100.7' AND destination_ip = '198.51.100.8' "
               f"AND created_at >= '{started}'")
    wait_until(lambda: int(scalar(q_det) or 0) >= 1, timeout)
    drained = wait_until(lambda: group_lag(PERSIST_GROUP, "detections") == 0, timeout, 2)
    time.sleep(2)
    dets = int(scalar(q_det) or 0)
    alerts = int(scalar(q_alert) or 0)
    report.add("RES-06", "Duplicate detection message", "same detection published twice to 'detections' "
               "with the detector's key (sourceIp), as a broker redelivery would",
               "1 detection, 1 alert", f"{dets} detection(s), {alerts} alert(s)",
               dets == 1 and alerts == 1 and bool(drained),
               "" if alerts <= 1 else "consumer.py inserts a new alert for every redelivered detection")


def r6_delayed_flows(report, timeout):
    if not FLOWS_FILE.exists():
        report.add("RES-07", "Delayed messages", "needs data/stream/test_attacks.flows.jsonl", "-",
                   "missing", False)
        return
    early, late = [], []
    for line in FLOWS_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        f = json.loads(line)["flow"]
        if f["source_ip"] == "192.168.1.77" and f["destination_ip"] == "10.0.0.5":
            late.append(line)
        else:
            early.append(line)
    out = DATA / "resilience"
    out.mkdir(exist_ok=True)
    (out / "early.jsonl").write_text("\n".join(early) + "\n", encoding="utf-8")
    (out / "late.jsonl").write_text("\n".join(late) + "\n", encoding="utf-8")
    compose("restart", "detector")
    publish_file("resilience/early.jsonl")
    time.sleep(10)
    since = iso_now()
    n = publish_file("resilience/late.jsonl")
    hit = wait_until(lambda: "DETECTION BRUTE_FORCE 192.168.1.77" in logs_since("detector", since), timeout, 3)
    report.add("RES-07", "Delayed messages", f"brute-force flows ({n}) sent 10 s after the rest",
               "BRUTE_FORCE still detected from late flows",
               "detected" if hit else "not detected", bool(hit))


def snapshot():
    counts = {t: int(scalar(f"SELECT COUNT(*) FROM {t}") or 0)
              for t in ("flows", "alerts", "detections", "audit_logs", "evaluation_runs")}
    status, body = api("/alerts?size=1")
    counts["api_alerts_total"] = body.get("total") if status == 200 and isinstance(body, dict) else None
    return counts


def admin_config():
    from common import API, ROOT, http
    password = None
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("ADMIN_PASSWORD="):
                password = line.split("=", 1)[1].strip()
    status, body, _ = http("POST", API + "/auth/login", {"username": "admin", "password": password or ""})
    token = body.get("token") if isinstance(body, dict) else None
    if not token:
        return None
    status, cfg, _ = http("GET", API + "/config/detection", headers={"Authorization": f"Bearer {token}"})
    return cfg if status == 200 else None


def r9_persistence(report, timeout):
    wait_until(lambda: group_lag(PERSIST_GROUP) == 0, timeout, 2)
    before = snapshot()
    cfg_before = admin_config()

    compose("restart", "db", timeout=300)
    wait_until(lambda: "healthy" in compose("ps", "db", check=False).stdout, 120, 3)
    wait_until(lambda: api("/health")[0] == 200, 60, 2)
    after_restart = snapshot()
    report.add("RES-09", "Data survives database restart (TC-16, F10)",
               "row counts before/after docker compose restart db",
               "identical counts, history queryable via API",
               "identical" if after_restart == before else f"before={before} after={after_restart}",
               after_restart == before and before["api_alerts_total"] is not None)

    compose("up", "-d", "--force-recreate", "--wait", "db", timeout=300)
    wait_until(lambda: api("/health")[0] == 200, 60, 2)
    after_recreate = snapshot()
    report.add("RES-10", "Data survives database container re-creation (TC-16, F10)",
               "docker compose up --force-recreate db (new container, same volume)",
               "identical counts", "identical" if after_recreate == before else
               f"before={before} after={after_recreate}", after_recreate == before)

    compose("restart", "api", timeout=300)
    wait_until(lambda: api("/health")[0] == 200, 60, 2)
    cfg_after = admin_config()
    report.add("RES-11", "Detection configuration survives API restart (TC-16, F10)",
               "GET /config/detection (admin) before/after docker compose restart api",
               "identical configuration",
               "identical" if cfg_before is not None and cfg_after == cfg_before else
               f"before={'ok' if cfg_before else 'unavailable'} after={'ok' if cfg_after else 'unavailable'}",
               cfg_before is not None and cfg_after == cfg_before)


def main():
    parser = argparse.ArgumentParser(description="NetGuard resilience tests (NFR04)")
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()

    report = Report("resilience", "NetGuard - Resilience tests")
    stack_up()
    pcap = ensure_pcap()
    skipped = skip_persist_backlog()
    if skipped:
        report.note(f"Entry condition: {skipped} unpersisted flows from an earlier load test were skipped "
                    "(persistence consumer offsets moved to the end of the 'flows' topic).")
    steps = [
        ("consumer instance killed", lambda: r1_consumer_instance_killed(report, pcap, args.timeout)),
        ("detector instance killed", lambda: r1b_detector_instance_killed(report, pcap, args.timeout)),
        ("detector down", lambda: r2_detector_down(report, pcap, args.timeout)),
        ("kafka restart", lambda: r3_kafka_restart(report, pcap, args.timeout)),
        ("db restart", lambda: r4_db_restart(report, pcap, args.timeout)),
        ("duplicate detection", lambda: r5_duplicate_detection(report, args.timeout)),
        ("delayed flows", lambda: r6_delayed_flows(report, args.timeout)),
        ("persistence", lambda: r9_persistence(report, args.timeout)),
    ]
    for name, step in steps:
        try:
            step()
        except Exception as e:
            report.add("RES-ERR", name, "-", "completes", f"aborted: {e}", False)
            compose("up", "-d", "--wait", check=False, timeout=600)
    compose("up", "-d", "--wait", check=False, timeout=600)
    report.note("Each scenario publishes test_attacks.pcap again, so the flows table grows by ~1.6k rows per scenario.")
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
