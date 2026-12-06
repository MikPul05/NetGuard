import argparse
import sys

from common import api, compose, psql


def grep_logs(service, needle):
    res = compose("logs", "--no-color", "--timestamps", service, check=False)
    return [l for l in (res.stdout + res.stderr).splitlines() if needle in l]


def main():
    parser = argparse.ArgumentParser(description="Trace one detection through the NetGuard pipeline")
    parser.add_argument("detection_id", nargs="?", help="detection ID (default: latest detection)")
    args = parser.parse_args()

    det_id = args.detection_id
    if not det_id:
        rows = psql("SELECT d.id FROM detections d JOIN alerts a ON a.id = d.alert_id "
                    "ORDER BY a.created_at DESC LIMIT 1")
        if not rows:
            sys.exit("No detections in the database")
        det_id = rows[0][0]
    if "'" in det_id:
        sys.exit("Invalid detection ID")

    print(f"== Detection {det_id}\n")
    rows = psql(f"SELECT d.type, d.severity, d.confidence, d.score, d.methods, d.window_start_unix_us, "
                f"d.window_seconds, d.input_source, a.id, a.source_ip, a.destination_ip, a.created_at "
                f"FROM detections d LEFT JOIN alerts a ON a.id = d.alert_id WHERE d.id = '{det_id}'")
    if not rows:
        sys.exit("Detection not found in the database")
    (dtype, sev, conf, score, methods, win_start, win_s, source, alert_id, src, dst, created) = rows[0]
    print("1. Input")
    print(f"   source: {source}")
    print(f"   window: start_us={win_start}, {win_s}s, {src} -> {dst}\n")

    status, trace = api(f"/detections/{det_id}/trace")
    print("2. Contributing flows (API /detections/<id>/trace)")
    if status == 200 and isinstance(trace, dict):
        print(f"   {trace.get('contributingFlowCount')} flows")
        for f in trace.get("flows", [])[:5]:
            print(f"   flow #{f['flowId']}: {f['sourceIp']} -> {f['destinationIp']}:{f['destinationPort']} "
                  f"proto={f['protocol']} packets={f['packets']} bytes={f['bytes']}")
    else:
        print(f"   API returned {status}")
    print()

    print("3. Detector (service: detector)")
    for line in grep_logs("detector", det_id) or ["   no log line (logs rotated or detector restarted)"]:
        print(f"   {line.strip()}")
    print()

    print("4. Persistence (service: consumer)")
    for line in grep_logs("consumer", det_id) or ["   no log line"]:
        print(f"   {line.strip()}")
    print()

    print("5. Stored result")
    print(f"   alert #{alert_id} created {created}")
    print(f"   type={dtype} severity={sev} confidence={conf} score={score} methods={methods}")


if __name__ == "__main__":
    main()
