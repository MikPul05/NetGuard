import copy
import shutil
import sys
import time
from datetime import datetime, timezone

from common import (API, FRONTEND, ROOT, Report, compose, ensure_pcap, group_assignment, group_lag, http,
                    http_get, iso_now, log, logs_since, psql, scalar, stack_up, stream_pcap, wait_until)

CONFIG_FILE = ROOT / "backend" / "config.toml"
GROUPS = ("netguard-detector", "netguard-detector-dst", "netguard-persistence-group")
PCAP_START = datetime.fromtimestamp(1760000000, timezone.utc)
SCANNER = "192.168.1.66"


def admin_password():
    for line in (ROOT / ".env").read_text().splitlines():
        if line.startswith("ADMIN_PASSWORD="):
            return line.split("=", 1)[1].strip()
    return ""


def all_drained():
    return all(group_lag(g) == 0 for g in GROUPS)


def restart_detectors():
    compose("restart", "detector", "detector-dst", timeout=300)
    wait_until(lambda: sum(group_assignment("netguard-detector").values()) == 3, 90, 3)


def replay(pcap):
    since = iso_now()
    published, _ = stream_pcap(pcap)
    wait_until(all_drained, 120, 3)
    time.sleep(12)
    text = logs_since("detector", since) + logs_since("detector-dst", since)
    types = {line.split("DETECTION ", 1)[1].split()[0] for line in text.splitlines() if "DETECTION " in line}
    return published, types


def api_json(path, token=None):
    status, body, _ = http("GET", API + path, headers={"Authorization": f"Bearer {token}"} if token else None)
    return status, body


def uc_import(report, pcap):
    before = int(scalar("SELECT COUNT(*) FROM flows") or 0)
    restart_detectors()
    published, types = replay(pcap)
    stored = int(scalar("SELECT COUNT(*) FROM flows") or 0) - before
    report.add("UC-01", "Import prepared traffic data (F01, F02, F04)", f"operator imports {pcap}",
               "all flows accepted, stored and analysed", f"published={published}, stored={stored}, "
               f"detection types={sorted(types)}", published > 0 and stored >= published and bool(types))
    return types


def uc_live_traffic(report):
    problems = []
    status, cur = api_json("/traffic/current")
    if status != 200 or not all(k in cur for k in ("flowsPerSec", "packetsPerSec", "bytesPerSec")):
        problems.append(f"/traffic/current {status}")
    sizes = {}
    for window in ("1s", "10s", "60s"):
        status, body = api_json(f"/traffic/timeseries?window={window}")
        points = body.get("points", body) if isinstance(body, dict) else body
        sizes[window] = len(points) if isinstance(points, list) else 0
        if status != 200 or not sizes[window]:
            problems.append(f"timeseries {window} {status}")
    status, talkers = api_json("/traffic/top-talkers?limit=5")
    if status != 200 or not talkers:
        problems.append(f"top-talkers {status}")
    status, _ = http_get(FRONTEND + "/api/traffic/current")
    if status != 200:
        problems.append(f"dashboard proxy {status}")
    report.add("UC-02", "View live traffic (F11, F12, F05)", "after the import: current rates, 1/10/60 s "
               "time series, top talkers, through the dashboard proxy", "all answer 200 with data",
               "ok" if not problems else "; ".join(problems) + f" (points per window {sizes})",
               not problems, f"points per window: {sizes}")


def uc_view_alerts(report, expected_types):
    status, latest = api_json("/alerts/latest")
    status2, page = api_json("/alerts?size=100")
    types = {a["type"] for a in (latest or [])} | {a["type"] for a in (page or {}).get("alerts", [])}
    missing = sorted(t for t in expected_types if t not in types)
    status3, _ = http_get(FRONTEND + "/api/alerts/latest")
    report.add("UC-03", "View alerts (F08, F11, F12)", "GET /alerts/latest and /alerts, dashboard proxy",
               "alerts of every detected type listed", f"statuses {status}/{status2}/{status3}, "
               f"missing types {missing}", status == status2 == status3 == 200 and not missing)


def uc_detection_details(report):
    rows = psql("SELECT a.id, d.id FROM alerts a JOIN detections d ON d.alert_id = a.id "
                f"WHERE a.source_ip = '{SCANNER}' AND d.type = 'PORT_SCAN' "
                "AND d.window_start_unix_us BETWEEN 1760000000000000 AND 1760000200000000 "
                "ORDER BY d.timestamp DESC LIMIT 1")
    if not rows:
        report.add("UC-04", "View detection details (F09, F15)", "port scan alert", "-", "no alert found", False)
        return
    alert_id, det_id = rows[0]
    s1, alert = api_json(f"/alerts/{alert_id}")
    s2, ev = api_json(f"/detections/{det_id}/evidence")
    s3, tr = api_json(f"/detections/{det_id}/trace")
    det = next((d for d in (alert or {}).get("detections", []) if d.get("detectionId") == det_id), {})
    ok = (s1 == s2 == s3 == 200 and bool(det.get("explanation")) and det.get("severity")
          and 0 <= float(det.get("confidence", -1)) <= 1 and bool((ev or {}).get("evidence"))
          and (tr or {}).get("contributingFlowCount", 0) > 0)
    report.add("UC-04", "View detection details (F08, F09, F15)", f"alert #{alert_id} -> detection {det_id}",
               "explanation, severity, confidence, evidence, contributing flows",
               f"severity={det.get('severity')}, confidence={det.get('confidence')}, "
               f"evidence={(ev or {}).get('evidence')}, flows={(tr or {}).get('contributingFlowCount')}", ok)


def uc_filter_history(report):
    t_from = PCAP_START.isoformat().replace("+00:00", "Z")
    t_to = PCAP_START.replace(minute=PCAP_START.minute + 5).isoformat().replace("+00:00", "Z")
    cases = {
        "type": ("type=PORT_SCAN", lambda a: a["type"] == "PORT_SCAN"),
        "severity": ("severity=CRITICAL", lambda a: a["severity"] == "CRITICAL"),
        "source": (f"sourceIp={SCANNER}", lambda a: a["sourceIp"] == SCANNER),
        "time": (f"from={t_from}&to={t_to}", lambda a: t_from <= a["timestamp"].replace("+00:00", "Z") <= t_to),
        "combined": (f"type=PORT_SCAN&sourceIp={SCANNER}&from={t_from}&to={t_to}",
                     lambda a: a["type"] == "PORT_SCAN" and a["sourceIp"] == SCANNER),
    }
    results, bad = {}, []
    for name, (query, check) in cases.items():
        status, body = api_json(f"/alerts?size=100&{query}")
        alerts = (body or {}).get("alerts", []) if isinstance(body, dict) else []
        results[name] = len(alerts)
        if status != 200 or not alerts or not all(check(a) for a in alerts):
            bad.append(f"{name}: status {status}, {len(alerts)} alerts")
    status, body = api_json("/alerts?type=PORT_SCAN&sourceIp=203.0.113.99")
    empty_ok = status == 200 and (body or {}).get("total") == 0
    report.add("UC-05", "Filter history by time, type, severity and source (F13)",
               "single filters, all combined, and a filter that matches nothing",
               "only matching alerts; empty result for no match", f"matches {results}, no-match ok={empty_ok}"
               + (f"; problems: {bad}" if bad else ""), not bad and empty_ok)


def uc_configure_rules(report, pcap):
    status, body, _ = http("POST", API + "/auth/login", {"username": "admin", "password": admin_password()})
    token = (body or {}).get("token") if isinstance(body, dict) else None
    if not token:
        report.add("UC-06", "Configure detection rules", "admin login", "token", f"login {status}", False)
        return
    auth = {"Authorization": f"Bearer {token}"}
    backup = CONFIG_FILE.with_suffix(".toml.functional-backup")
    had_file = CONFIG_FILE.exists()
    if had_file:
        shutil.copy(CONFIG_FILE, backup)
    _, original = api_json("/config/detection", token)
    changed = copy.deepcopy(original)
    changed["rules"]["port_scan"]["min_unique_dst_ports"] = 100000
    try:
        since = iso_now()
        audit_before = int(scalar("SELECT COUNT(*) FROM audit_logs") or 0)
        put_status, _, _ = http("PUT", API + "/config/detection", changed, headers=auth)
        reloaded = wait_until(lambda: "detection config updated" in logs_since("detector", since), 45, 3)
        audit_after = int(scalar("SELECT COUNT(*) FROM audit_logs") or 0)
        restart_detectors()
        _, types_high = replay(pcap)

        restore_status, _, _ = http("PUT", API + "/config/detection", original, headers=auth)
        restart_detectors()
        _, types_back = replay(pcap)
    finally:
        http("PUT", API + "/config/detection", original, headers=auth)
        if had_file:
            shutil.copy(backup, CONFIG_FILE)
            backup.unlink()
    report.add("UC-06a", "Admin changes a detection rule (F06, F10)",
               "PUT /config/detection: port_scan.min_unique_dst_ports 20 -> 100000",
               "200, audit log entry, running detectors reload the config",
               f"PUT {put_status}, audit +{audit_after - audit_before}, detectors reloaded: {bool(reloaded)}",
               put_status == 200 and audit_after > audit_before and bool(reloaded))
    report.add("UC-06b", "Detection follows the new threshold (TC-11)", f"{pcap} replayed with the raised threshold",
               "no PORT_SCAN, other attack types still detected", f"types={sorted(types_high)}",
               "PORT_SCAN" not in types_high and bool(types_high - {"PORT_SCAN"}))
    report.add("UC-06c", "Restored threshold detects the scan again (TC-11)",
               f"original config restored (PUT {restore_status}), {pcap} replayed",
               "PORT_SCAN detected again", f"types={sorted(types_back)}", "PORT_SCAN" in types_back)


def main():
    report = Report("functional", "NetGuard - Functional tests: use cases from Test Plan 8.2")
    stack_up()
    pcap = ensure_pcap()
    detected = set()
    steps = [
        ("import", lambda: detected.update(uc_import(report, pcap) or set())),
        ("live traffic", lambda: uc_live_traffic(report)),
        ("view alerts", lambda: uc_view_alerts(report, detected)),
        ("detection details", lambda: uc_detection_details(report)),
        ("filter history", lambda: uc_filter_history(report)),
        ("configure rules", lambda: uc_configure_rules(report, pcap)),
    ]
    for name, step in steps:
        try:
            step()
        except Exception as e:
            report.add("UC-ERR", name, "-", "completes", f"aborted: {e}", False)
    report.note("Use cases from Test Plan 8.2: import, view live traffic, view alerts, view detection details, "
                "filter history, configure rules. UI behaviour of the same use cases is covered by the frontend "
                "component tests (npm test).")
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
