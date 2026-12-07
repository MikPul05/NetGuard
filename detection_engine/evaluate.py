import argparse
import csv
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone

import tomllib

from flow_reader import read_flows, is_connection_attempt
from windows import window_start
from engine import detect

US = 1_000_000


def read_labels(path):
    labels = []
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            labels.append({
                "start_us": int(float(row["start_unix_s"]) * US),
                "end_us": int(float(row["end_unix_s"]) * US),
                "source": ipaddress.ip_network(row["source_ip"]),
                "destination_ip": row["destination_ip"],
                "attack_type": row["attack_type"],
            })
    return labels


def build_units(flows, window_seconds):
    units = {}
    for flow in flows:
        if is_connection_attempt(flow):
            key = (flow["source_ip"], window_start(flow["start_time_unix_us"], window_seconds))
            units.setdefault(key, set()).add(flow["destination_ip"])
    return units


def unit_is_attack(src, start_us, window_seconds, labels):
    end_us = start_us + window_seconds * US
    for lab in labels:
        if lab["start_us"] < end_us and lab["end_us"] >= start_us and ipaddress.ip_address(src) in lab["source"]:
            return lab
    return None


def unit_is_flagged(src, start_us, window_seconds, dsts, detections):
    end_us = start_us + window_seconds * US
    for d in detections:
        d_end = d["window_start_unix_us"] + d["window_seconds"] * US
        if not (d["window_start_unix_us"] < end_us and d_end > start_us):
            continue
        if d["source_ip"] == src:
            return True
        if d["source_ip"] == "multiple" and d["destination_ip"] in dsts:
            return True
    return False


def metrics(units, labels, detections, window_seconds):
    tp = fp = fn = tn = 0
    detected_labels = set()
    for (src, start_us), dsts in units.items():
        label = unit_is_attack(src, start_us, window_seconds, labels)
        flagged = unit_is_flagged(src, start_us, window_seconds, dsts, detections)
        if label and flagged:
            tp += 1
            detected_labels.add(label["attack_type"])
        elif flagged:
            fp += 1
        elif label:
            fn += 1
        else:
            tn += 1

    def div(a, b):
        return a / b if b else 0.0

    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": precision,
        "recall": recall,
        "F1": div(2 * precision * recall, precision + recall),
        "FPR": div(fp, fp + tn),
        "FNR": div(fn, fn + tp),
        "detected_attacks": detected_labels,
    }


def save_runs(db_url, results):
    """Store one evaluation_runs row per method (dashboard quality panel / history)."""
    import psycopg2  # only needed with --save

    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    conn = psycopg2.connect(db_url)
    try:
        with conn, conn.cursor() as cur:
            # rule, statistical, combined; combined gets the newest timestamp, so the
            # dashboard (latest run) shows the combined result
            for i, (name, m) in enumerate(results.items()):
                cur.execute(
                    """INSERT INTO evaluation_runs
                           (run_id, timestamp, tp, fp, fn, tn, precision, recall, f1, fpr, fnr,
                            detected_attacks)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (run_id) DO NOTHING""",
                    (f"eval-{stamp}-{name}"[:50], now + timedelta(milliseconds=i),
                     m["TP"], m["FP"], m["FN"], m["TN"],
                     m["precision"], m["recall"], m["F1"], m["FPR"], m["FNR"],
                     json.dumps(sorted(m["detected_attacks"]))))
    finally:
        conn.close()
    return stamp


def main():
    parser = argparse.ArgumentParser(description="NetGuard - detection quality evaluation")
    parser.add_argument("flows", help="flows JSONL file produced by the Flow Extractor")
    parser.add_argument("labels", help="ground truth labels CSV file")
    parser.add_argument("--config", default="config.toml", help="configuration file with thresholds")
    parser.add_argument("--save", action="store_true",
                        help="store the results in the evaluation_runs table (needs DATABASE_URL)")
    parser.add_argument("--db-url", default=os.environ.get("DATABASE_URL"), help="PostgreSQL URL for --save")
    args = parser.parse_args()

    with open(args.config, "rb") as f:
        config = tomllib.load(f)

    flows, _ = read_flows(args.flows)
    labels = read_labels(args.labels)
    result = detect(flows, config)
    w = config["evaluation"]["window_seconds"]
    units = build_units(flows, w)

    print(f"Evaluation units: {len(units)}  (host, {w} s window)")
    print(f"Labelled attacks: {', '.join(l['attack_type'] for l in labels)}\n")
    print(f"{'Method':14s} {'TP':>4s} {'FP':>4s} {'FN':>4s} {'TN':>5s} "
          f"{'Precision':>10s} {'Recall':>7s} {'F1':>6s} {'FPR':>6s} {'FNR':>6s}")
    results = {name: metrics(units, labels, result[name], w) for name in ["rule", "statistical", "combined"]}
    for name, m in results.items():
        print(f"{name:14s} {m['TP']:4d} {m['FP']:4d} {m['FN']:4d} {m['TN']:5d} "
              f"{m['precision']:10.3f} {m['recall']:7.3f} {m['F1']:6.3f} {m['FPR']:6.3f} {m['FNR']:6.3f}")

    print("\nAttacks detected by each method:")
    all_types = [l["attack_type"] for l in labels]
    for name, m in results.items():
        marks = "  ".join(f"{t}:{'YES' if t in m['detected_attacks'] else 'no'}" for t in all_types)
        print(f"  {name:12s} {marks}")

    if args.save:
        if not args.db_url:
            print("\n--save: no database URL (set DATABASE_URL or pass --db-url), results not stored")
            return
        try:
            stamp = save_runs(args.db_url, results)
            print(f"\nSaved to evaluation_runs: eval-{stamp}-rule / -statistical / -combined")
        except Exception as e:  # reporting must not fail because of the database
            print(f"\n--save failed: {e}")


if __name__ == "__main__":
    main()