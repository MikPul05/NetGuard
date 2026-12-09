import os
import ipaddress
import json
import logging
import time
import psycopg2
from psycopg2.extras import execute_values, Json
from kafka import KafkaConsumer
from kafka.errors import NoBrokersAvailable

DB_URL = os.environ["DATABASE_URL"]
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")
DETECTIONS_TOPIC = os.getenv("DETECTIONS_TOPIC", "detections")
FLOWS_TOPIC = os.getenv("FLOWS_TOPIC", "flows")
BATCH_SIZE = 500
FLUSH_INTERVAL_SEC = 0.5
IMPORT_HEADER = "netguard-import-id"

log = logging.getLogger("netguard.consumer")


def import_id_of(message):
    for key, value in message.headers or []:
        if key == IMPORT_HEADER and value:
            return value.decode("utf-8", "replace")
    return None


def where(message):
    return f"topic={message.topic} partition={message.partition} offset={message.offset} import={import_id_of(message) or '-'}"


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
        except psycopg2.OperationalError as e:
            log.warning("waiting for PostgreSQL: %s", str(e).strip().splitlines()[0])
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
            log.info("subscribed to Kafka topics '%s', '%s'", DETECTIONS_TOPIC, FLOWS_TOPIC)
            return consumer
        except NoBrokersAvailable:
            log.warning("waiting for Kafka broker %s", KAFKA_BOOTSTRAP)
            time.sleep(3)


def persist_detection(data, cur):
    det_id = data.get("detectionId")
    if not det_id:
        raise ValueError("detection without detectionId")

    cur.execute("SELECT alert_id FROM detections WHERE id = %s;", (det_id,))
    existing = cur.fetchone()

    score = float(data.get("score", 0.0))
    methods = data.get("detectionMethods", ["rule"])
    severity = calculate_severity(score, methods)
    confidence = calculate_confidence(score, methods)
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
            evidence = EXCLUDED.evidence,
            input_source = EXCLUDED.input_source;
    """, (
        det_id, alert_id, ts, attack_type, severity, confidence,
        score,
        int(data.get("windowStartUnixUs", 0)),
        int(data.get("windowSeconds", 10)),
        json.dumps(methods),
        explanation,
        json.dumps(data.get("evidence", {})),
        json.dumps(data.get("thresholds", {})),
        json.dumps(data.get("statisticalEvidence", {})),
        json.dumps(data.get("input", {}))
    ))
    return alert_id, bool(existing)


def optional_int(value):
    return None if value is None else int(value)


def check_flow_values(row):
    start, duration, src, dst, sport, dport, proto, packets, size = row[:9]
    for name, ip in (("source_ip", src), ("destination_ip", dst)):
        try:
            ipaddress.ip_address(ip)
        except (TypeError, ValueError):
            raise ValueError(f"{name} {ip!r} is not a valid IP address")
    for name, port in (("source_port", sport), ("destination_port", dport)):
        if port is not None and not 0 <= port <= 65535:
            raise ValueError(f"{name} {port} is not a port number 0-65535")
    if not 0 <= proto <= 255:
        raise ValueError(f"protocol {proto} is not an IP protocol number 0-255")
    if start <= 0:
        raise ValueError(f"start_time_unix_us {start} is not positive")
    if duration < 0:
        raise ValueError(f"duration_us {duration} is negative")
    if packets < 1:
        raise ValueError(f"packet_count {packets} must be >= 1")
    if size < 0:
        raise ValueError(f"byte_count {size} is negative")
    return row


def parse_flow_tuple(data):
    if not isinstance(data, dict):
        raise ValueError(f"flow event is {type(data).__name__}, expected a JSON object")
    flow = data["flow"] if isinstance(data.get("flow"), dict) else data
    input_meta = data.get("input") if isinstance(data.get("input"), dict) else {}

    tcp_flags = (
        flow.get("tcp_flag_counts")
        or flow.get("tcpFlags")
        or flow.get("tcp_flags")
        or {}
    )
    vlan_ids = flow.get("vlan_ids") or flow.get("vlanIds") or []
    icmpv6 = flow.get("icmpv6") if flow.get("icmpv6") is not None else flow.get("icmpV6")

    return (
        int(flow.get("startTimeUnixUs", flow.get("start_time_unix_us", 0))),
        int(flow.get("durationUs", flow.get("duration_us", 0))),
        flow.get("sourceIp", flow.get("source_ip", "0.0.0.0")),
        flow.get("destinationIp", flow.get("destination_ip", "0.0.0.0")),
        optional_int(flow.get("sourcePort", flow.get("source_port"))),
        optional_int(flow.get("destinationPort", flow.get("destination_port"))),
        int(flow.get("protocol", 6)),
        int(flow.get("packetCount", flow.get("packet_count", 1))),
        int(flow.get("byteCount", flow.get("byte_count", 64))),
        Json(tcp_flags),
        Json(vlan_ids),
        Json(icmpv6) if icmpv6 is not None else None,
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
                tcp_flags, vlan_ids, icmpv6, input_file
            ) VALUES %s;
        """, flow_batch, page_size=BATCH_SIZE)
    db_conn.commit()
    flow_batch.clear()


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("kafka").setLevel(logging.WARNING)
    log.info("starting NetGuard ingestion consumer")
    db_conn = get_db()
    consumer = create_consumer()
    flow_batch = []
    last_flush = time.monotonic()
    failed = False

    try:
        while True:
            records = consumer.poll(timeout_ms=200, max_records=BATCH_SIZE)
            for _, messages in records.items():
                for message in messages:
                    try:
                        data = json.loads(message.value.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as e:
                        log.warning("rejected message %s: invalid JSON (%s)", where(message), e.__class__.__name__)
                        continue

                    if message.topic == FLOWS_TOPIC:
                        try:
                            flow_batch.append(check_flow_values(parse_flow_tuple(data)))
                        except (ValueError, TypeError, AttributeError, KeyError) as e:
                            log.warning("rejected flow %s: %s", where(message), e)
                            continue
                        if len(flow_batch) >= BATCH_SIZE:
                            flush_flows(flow_batch, db_conn)
                            last_flush = time.monotonic()

                    elif message.topic == DETECTIONS_TOPIC:
                        flush_flows(flow_batch, db_conn)
                        last_flush = time.monotonic()
                        det_id = data.get("detectionId") if isinstance(data, dict) else None
                        try:
                            if not isinstance(data, dict):
                                raise ValueError(f"detection is {type(data).__name__}, expected a JSON object")
                            with db_conn.cursor() as cur:
                                alert_id, updated = persist_detection(data, cur)
                            db_conn.commit()
                        except (ValueError, TypeError, AttributeError, KeyError, psycopg2.DataError,
                                psycopg2.IntegrityError) as e:
                            db_conn.rollback()
                            log.warning("rejected detection %s id=%s: %s", where(message), det_id or "-",
                                        str(e).strip().splitlines()[0] if str(e).strip() else e.__class__.__name__)
                            continue
                        imports = ",".join(data.get("input", {}).get("importIds") or []) if isinstance(
                            data.get("input"), dict) else ""
                        log.info("%s detection %s type=%s alert=%d import=%s",
                                 "updated" if updated else "stored", det_id, data.get("type"), alert_id,
                                 imports or "-")

            if flow_batch and (time.monotonic() - last_flush) >= FLUSH_INTERVAL_SEC:
                flush_flows(flow_batch, db_conn)
                last_flush = time.monotonic()

    except KeyboardInterrupt:
        log.info("shutting down")
    except psycopg2.Error as e:
        failed = True
        log.error("database error, exiting without committing Kafka offsets so %d buffered flows are "
                  "redelivered after restart: %s", len(flow_batch), str(e).strip().splitlines()[0])
        raise
    finally:
        if flow_batch and not failed:
            try:
                flush_flows(flow_batch, db_conn)
            except psycopg2.Error as e:
                failed = True
                log.error("could not flush %d buffered flows: %s", len(flow_batch), str(e).strip().splitlines()[0])
        consumer.close(autocommit=not failed)
        if not db_conn.closed:
            db_conn.close()


if __name__ == "__main__":
    main()
