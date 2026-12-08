import re
import subprocess
import sys
import time

from common import (DATA, ROOT, Report, compose, ensure_pcap, group_assignment, group_lag, iso_now, log,
                    logs_since, psql, service_containers, stack_up, tool, wait_until)

LINE = re.compile(r"^(?:\S+\s+\|\s)?(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}) (DEBUG|INFO|WARNING|ERROR|CRITICAL) "
                  r"([\w.]+): (.*)$")
IMPORT_ID = re.compile(r"import=(imp-[0-9A-Za-z-]+)")
GROUPS = ("netguard-detector", "netguard-detector-dst")


def structured(text):
    return [m for m in (LINE.match(l) for l in text.splitlines()) if m]


def lag_zero():
    lags = [group_lag(g) for g in GROUPS] + [group_lag("netguard-persistence-group")]
    return all(l == 0 for l in lags)


def run_cli(*args):
    res = compose("run", "--rm", "-T", "netguard", *args, check=False, timeout=300)
    return res.returncode, res.stdout + res.stderr


def import_log_lines(import_id):
    path = DATA / "logs" / "imports.log"
    return [l for l in path.read_text().splitlines() if import_id in l] if path.exists() else []


def test_successful_import(report, pcap, timeout):
    compose("restart", "detector", "detector-dst", timeout=300)
    wait_until(lambda: sum(group_assignment("netguard-detector").values()) == 3, 90, 3)
    since = iso_now()
    rc, out = run_cli("stream", pcap)
    ids = IMPORT_ID.findall(out)
    import_id = ids[0] if ids else None
    importer = [m for m in structured(out) if m.group(3) == "netguard.importer"]
    publisher = [m for m in structured(out) if m.group(3) == "netguard.publish"]
    report.add("OBS-01", "Import gets a correlation ID (TC-33, NFR08)", f"netguard stream {pcap}",
               "importer and publisher log lines with timestamp, level, component and import=<id>",
               f"exit={rc}, import id={import_id}, importer lines={len(importer)}, publisher lines={len(publisher)}",
               rc == 0 and bool(import_id) and bool(importer) and bool(publisher)
               and all(import_id in m.group(4) for m in importer + publisher))
    if not import_id:
        return None
    persisted = import_log_lines(import_id)
    report.add("OBS-02", "Import log kept after the one-off container exits (TC-33)",
               "data/logs/imports.log", "start and result lines of the import",
               f"{len(persisted)} line(s): " + " | ".join(l.split(': ', 1)[-1][:60] for l in persisted[:3]),
               any("extract ok" in l for l in persisted) and any("publish ok" in l for l in persisted))

    wait_until(lag_zero, timeout, 3)
    time.sleep(12)
    det_lines = [l for l in (logs_since("detector", since) + logs_since("detector-dst", since)).splitlines()
                 if "DETECTION" in l and import_id in l]
    con_lines = [l for l in logs_since("consumer", since).splitlines() if import_id in l and "detection" in l]
    stored = psql(f"SELECT count(*) FROM detections WHERE input_source->'importIds' ? '{import_id}'")
    stored = int(stored[0][0]) if stored else 0
    report.add("OBS-03", "Correlation ID follows the data to detections (TC-33, F15)",
               f"same import, logs of detector and consumer, detections table",
               "detector and consumer lines with the import id, detections linked to it in the database",
               f"detector lines={len(det_lines)}, consumer lines={len(con_lines)}, stored detections={stored}",
               bool(det_lines) and bool(con_lines) and stored > 0)

    res = subprocess.run([sys.executable, str(ROOT / "tests" / "trace.py"), "--import-id", import_id],
                         capture_output=True, text=True, cwd=ROOT)
    report.add("OBS-04", "Import traceable with one command", f"python3 tests/trace.py --import-id {import_id}",
               "exit 0, importer + detector + consumer + stored detections listed",
               f"exit={res.returncode}, linked detections line: "
               + next((l.strip() for l in res.stdout.splitlines() if l.startswith("5.")), "-"),
               res.returncode == 0 and "Stored detections linked to this import: 0" not in res.stdout)
    return import_id


def test_failed_import(report):
    bad = DATA / "badinput"
    bad.mkdir(exist_ok=True)
    (bad / "observability_random.pcap").write_bytes(b"\x00\x01not-a-capture" * 50)
    rc, out = run_cli("stream", "badinput/observability_random.pcap")
    ids = IMPORT_ID.findall(out)
    import_id = ids[0] if ids else None
    errors = [m for m in structured(out) if m.group(2) == "ERROR" and m.group(3) == "netguard.importer"]
    cause = errors[0].group(4) if errors else ""
    persisted = import_log_lines(import_id) if import_id else []
    report.add("OBS-05", "Failed import diagnosable from logs only (TC-33)",
               "netguard stream on a file that is not a capture",
               "non-zero exit, ERROR line with timestamp, component, import id and cause, kept in imports.log",
               f"exit={rc}, cause='{cause[:110]}', in imports.log={any('ERROR' in l for l in persisted)}",
               rc != 0 and bool(errors) and "cause=" in cause and "unknown file format" in cause
               and any("ERROR" in l for l in persisted))


def test_rejected_messages(report):
    since = iso_now()
    marker = "imp-observability-junk"
    compose(*tool("/tests/tools/kafka_produce.py", "flows", "--import-id", marker),
            input_text='{"schema_version": 7, "flow": {}}\nnot json\n')
    compose(*tool("/tests/tools/kafka_produce.py", "detections", "--import-id", marker),
            input_text='{"type": "PORT_SCAN"}\n')
    wait_until(lag_zero, 60, 3)
    time.sleep(3)
    det = [m for m in structured(logs_since("detector", since) + logs_since("detector-dst", since))
           if m.group(2) == "WARNING" and marker in m.group(4)]
    con = [m for m in structured(logs_since("consumer", since)) if m.group(2) == "WARNING" and marker in m.group(4)]
    has_position = all("partition=" in m.group(4) and "offset=" in m.group(4) for m in det + con)
    report.add("OBS-06", "Rejected messages logged with cause and position (TC-33, TC-02)",
               "2 junk flows and 1 incomplete detection with import id header",
               "WARNING lines in detector and consumer with import id, partition, offset and reason",
               f"detector warnings={len(det)}, consumer warnings={len(con)}, examples: "
               + " | ".join(m.group(4)[-70:] for m in (det[:1] + con[:1])),
               bool(det) and bool(con) and has_position)


def test_instance_failure(report, timeout):
    ids = service_containers("detector")
    if len(ids) < 2:
        report.add("OBS-07", "Instance failure visible in logs (TC-33)", "needs 2 detector instances", "-",
                   f"{len(ids)} instance(s)", False)
        return
    since = iso_now()
    subprocess.run(["docker", "kill", ids[0]], capture_output=True)
    hit = wait_until(lambda: [m for m in structured(logs_since("detector", since))
                              if "partitions assigned" in m.group(4)], timeout, 3)
    line = hit[0].group(0)[-110:] if hit else "none"
    report.add("OBS-07", "Instance failure visible in logs (TC-33, NFR04)",
               "docker kill 1 of 2 detector instances",
               "surviving instance logs the partition takeover with timestamp and group",
               line, bool(hit))
    compose("up", "-d", "--wait", "detector", timeout=300)


def test_format(report, since):
    services = ["detector", "detector-dst", "consumer", "migrate"]
    total = bad = 0
    examples = []
    for svc in services:
        for raw in logs_since(svc, since).splitlines():
            text = raw.split("|", 1)[1].strip() if "|" in raw else raw.strip()
            if not text:
                continue
            total += 1
            if not LINE.match(text):
                bad += 1
                if len(examples) < 2:
                    examples.append(f"{svc}: {text[:70]}")
    report.add("OBS-08", "Every log line has timestamp, level and component (NFR08)",
               f"all lines of {', '.join(services)} during the test", "100 % structured lines",
               f"{total - bad}/{total} structured" + (f"; e.g. {' / '.join(examples)}" if examples else ""),
               total > 0 and bad == 0)


def main():
    report = Report("observability", "NetGuard - Observability tests (TC-33, NFR08)")
    stack_up()
    pcap = ensure_pcap()
    since = iso_now()
    for name, step in [("successful import", lambda: test_successful_import(report, pcap, 120)),
                       ("failed import", lambda: test_failed_import(report)),
                       ("rejected messages", lambda: test_rejected_messages(report)),
                       ("instance failure", lambda: test_instance_failure(report, 120)),
                       ("log format", lambda: test_format(report, since))]:
        try:
            step()
        except Exception as e:
            report.add("OBS-ERR", name, "-", "completes", f"aborted: {e}", False)
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
