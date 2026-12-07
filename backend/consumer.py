import os
import json
import time
from datetime import datetime, timezone
import psycopg2
from psycopg2.extras import execute_values
from kafka import KafkaConsumer
from kafka.errors import NoBrokersAvailable

DB_URL = os.environ["DATABASE_URL"]
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
DETECTIONS_TOPIC = os.getenv("DETECTIONS_TOPIC", "detections")
FLOWS_TOPIC = os.getenv("FLOWS_TOPIC", "flows")
BATCH_SIZE = 500
FLUSH_INTERVAL_SEC = 0.5


def calculate_severity(score, methods):
    is_combined = len(methods) > 1
    if score >= 4.0 or (score >= 2.5 and is_combined):
        return "CRITICAL"
    elif score >= 2.0 or is_combined:
        return "HIGH"
    elif score >= 1.2:
        return "MEDIUM"
    return "LOW"


def calculate_confidence(score, methods):
    base = min(0.85, 0.5 + (score * 0.1))
    if len(methods) > 1:
        base = min(1.0, base + 0.15)
    return round(base, 2)


def generate_explanation(det):
    t = det.get("type", "UNKNOWN")
    ev = det.get("evidence", {})
    methods = det.get("detectionMethods", ["rule"])
    methods_str = " & ".join(methods)

    if t == "PORT_SCAN":
        return f"Port scan detected via {methods_str}: {det.get('sourceIp')} contacted {ev.get('uniqueDstPorts')} unique ports."
    elif t == "BRUTE_FORCE":
        return f"Brute force attempt detected via {methods_str}: {ev.get('connectionAttempts')} attempts against port {ev.get('destinationPort')}."
    elif t == "DOS_DDOS":
        return f"DoS flood targeting {det.get('destinationIp')} with {ev.get('connectionAttempts')} attempts."
    elif t == "SUSPICIOUS_CONNECTION_PATTERN":
        stat = det.get("statisticalEvidence", {})
        return f"Statistical anomaly: {stat.get('zScoreFeature')} reached Z-score of {stat.get('zScore')} (baseline: {stat.get('baselineMean')})."
    return f"Anomaly detected by {methods_str} with score {det.get('score', 1.0)}."


def get_db():
    while True:
        try:
            return psycopg2.connect(DB_URL)
        except psycopg2.OperationalError:
            print("[Worker] Waiting for PostgreSQL database...")
            time.sleep(2)


def create_consumer():
    while True:
        try:
            consumer = KafkaConsumer(
                DETECTIONS_TOPIC,
                FLOWS_TOPIC,
                bootstrap_servers=[KAFKA_BOOTSTRAP],
                auto_offset_reset="earliest",
                enable_auto_commit=True,
                group_id="netguard-persistence-group"
            )
            print(f"[Worker] Subscribed to Kafka topics: '{DETECTIONS_TOPIC}', '{FLOWS_TOPIC}'")
            return consumer
        except NoBrokersAvailable:
            print("[Worker] Waiting for Kafka broker...")
            time.sleep(3)


def persist_detection(data, cur):
    det_id = data.get("detectionId")
    if not det_id:
        return

    # 1. Check if this detection ID already exists to avoid duplicate alerts
    cur.execute("SELECT alert_id FROM detections WHERE id = %s;", (det_id,))
    existing = cur.fetchone()

    severity = calculate_severity(data)
    confidence = calculate_confidence(data)
    explanation = generate_explanation(data)
    ts = data.get("timestamp")
    attack_type = data.get("type", "UNKNOWN")
    src_ip = data.get("sourceIp", "0.0.0.0")
    dst_ip = data.get("destinationIp", "0.0.0.0")

    if existing:
        alert_id = existing[0]
        cur.execute("""
            UPDATE alerts
            SET timestamp = %s, type = %s, severity = %s, source_ip = %s, destination_ip = %s
            WHERE id = %s;
        """, (ts, attack_type, severity, src_ip, dst_ip, alert_id))
    else:
        cur.execute("""
            INSERT INTO alerts (timestamp, type, severity, source_ip, destination_ip)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id;
        """, (ts, attack_type, severity, src_ip, dst_ip))
        alert_id = cur.fetchone()[0]

    # 2. Upsert the detection record linked to that single alert_id
    cur.execute("""
        INSERT INTO detections (
            id, alert_id, timestamp, type, severity, confidence, score,
            window_start_unix_us, window_seconds, methods, explanation,
            evidence, thresholds, statistical_evidence, input_source
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (id) DO UPDATE SET
            severity = EXCLUDED.severity,
            confidence = EXCLUDED.confidence,
            score = EXCLUDED.score,
            explanation = EXCLUDED.explanation,
            evidence = EXCLUDED.evidence;
    """, (
        det_id, alert_id, ts, attack_type, severity, confidence,
        float(data.get("score", 0.0)),
        int(data.get("windowStartUnixUs", 0)),
        int(data.get("windowSeconds", 10)),
        json.dumps(data.get("detectionMethods", [])),
        explanation,
        json.dumps(data.get("evidence", {})),
        json.dumps(data.get("thresholds", {})),
        json.dumps(data.get("statisticalEvidence", {})),
        json.dumps(data.get("input", {}))
    ))


def persist_flow(data, cur):
    # Unwrap nested "flow" payload if present, otherwise fall back to root dict
    flow = data["flow"] if isinstance(data.get("flow"), dict) else data
    input_meta = data.get("input") if isinstance(data.get("input"), dict) else {}

    cur.execute("""
        INSERT INTO flows (
            start_time_unix_us, duration_us, source_ip, destination_ip,
            source_port, destination_port, protocol, packet_count, byte_count,
            tcp_flags, input_file
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
    """, (
        int(flow.get("startTimeUnixUs", flow.get("start_time_unix_us", 0))),
        int(flow.get("durationUs", flow.get("duration_us", 0))),
        flow.get("sourceIp", flow.get("source_ip", "0.0.0.0")),
        flow.get("destinationIp", flow.get("destination_ip", "0.0.0.0")),
        flow.get("sourcePort", flow.get("source_port")),
        flow.get("destinationPort", flow.get("destination_port")),
        int(flow.get("protocol", 6)),
        int(flow.get("packetCount", flow.get("packet_count", 1))),
        int(flow.get("byteCount", flow.get("byte_count", 64))),
        json.dumps(flow.get("tcpFlags", flow.get("tcp_flags", {}))),
        flow.get("inputFile", flow.get("input_file", input_meta.get("file", "stream")))
    ))

    def parse_flow_tuple(data):
        flow = data["flow"] if isinstance(data.get("flow"), dict) else data
        input_meta = data.get("input") if isinstance(data.get("input"), dict) else {}
        return (
            int(flow.get("startTimeUnixUs", flow.get("start_time_unix_us", 0))),
            int(flow.get("durationUs", flow.get("duration_us", 0))),
            flow.get("sourceIp", flow.get("source_ip", "0.0.0.0")),
            flow.get("destinationIp", flow.get("destination_ip", "0.0.0.0")),
            flow.get("sourcePort", flow.get("source_port")),
            flow.get("destinationPort", flow.get("destination_port")),
            int(flow.get("protocol", 6)),
            int(flow.get("packetCount", flow.get("packet_count", 1))),
            int(flow.get("byteCount", flow.get("byte_count", 64))),
            json.dumps(flow.get("tcpFlags", flow.get("tcp_flags", {}))),
            flow.get("inputFile", flow.get("input_file", input_meta.get("file", "stream")))
        )

    def flush_flows(flow_batch, db_conn):
        if not flow_batch:
            return
        with db_conn.cursor() as cur:
            execute_values(cur, """
                INSERT INTO flows (
                    start_time_unix_us, duration_us, source_ip, destination_ip,
                    source_port, destination_port, protocol, packet_count, byte_count,
                    tcp_flags, input_file
                ) VALUES %s;
            """, flow_batch, page_size=BATCH_SIZE)
        db_conn.commit()
        flow_batch.clear()


def main():
    print("[Worker] Starting NetGuard Ingestion Consumer...")
    db_conn = get_db()
    consumer = create_consumer()
    flow_batch = []
    last_flush = time.monotonic()

    while True:
        records = consumer.poll(timeout_ms=200, max_records=BATCH_SIZE)
        for _, messages in records.items():
            for message in messages:
                try:
                    data = json.loads(message.value.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

                if message.topic == FLOWS_TOPIC:
                    flow_batch.append(parse_flow_tuple(data))
                elif message.topic == DETECTIONS_TOPIC:
                    # Flush pending flows first so /trace sees them immediately
                    flush_flows(flow_batch, db_conn)
                    with db_conn.cursor() as cur:
                        persist_detection(data, cur)
                    db_conn.commit()
                    last_flush = time.monotonic()

        if len(flow_batch) >= BATCH_SIZE or (flow_batch and time.monotonic() - last_flush >= FLUSH_INTERVAL_SEC):
            flush_flows(flow_batch, db_conn)
            last_flush = time.monotonic()


if __name__ == "__main__":
    main()