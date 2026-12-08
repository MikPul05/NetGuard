from flask import Blueprint, request, jsonify
import psycopg2
from psycopg2.extras import RealDictCursor
import os
import time
from validators import parse_int_param, validate_port, validate_ip, validate_protocol

traffic_bp = Blueprint('traffic', __name__)
DB_URL = os.environ["DATABASE_URL"]

WINDOW_MAP = {
    '1s': 1,
    '10s': 10,
    '60s': 60,
}


def get_db():
    return psycopg2.connect(DB_URL, cursor_factory=RealDictCursor)


@traffic_bp.route('/traffic/current', methods=['GET'])
def get_current_traffic():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT MAX(start_time_unix_us) as latest_us FROM flows;")
    res = cur.fetchone()
    latest_us = res['latest_us'] if res and res['latest_us'] else int(time.time() * 1_000_000)
    window_start_us = latest_us - (10 * 1_000_000)

    cur.execute("""
        SELECT COUNT(*) as flow_count,
               COALESCE(SUM(packet_count), 0) as total_packets,
               COALESCE(SUM(byte_count), 0) as total_bytes
        FROM flows
        WHERE start_time_unix_us >= %s AND start_time_unix_us <= %s;
    """, (window_start_us, latest_us))
    stats = cur.fetchone()
    cur.close()
    conn.close()

    window_sec = 10.0
    return jsonify({
        "windowSeconds": window_sec,
        "flowsPerSec": round(float(stats["flow_count"]) / window_sec, 2),
        "packetsPerSec": round(float(stats["total_packets"]) / window_sec, 2),
        "bytesPerSec": round(float(stats["total_bytes"]) / window_sec, 2)
    })


@traffic_bp.route('/traffic/timeseries', methods=['GET'])
def get_traffic_timeseries():
    window = request.args.get('window', '10s')
    if window not in WINDOW_MAP:
        raise ValueError(f"Parameter 'window' must be one of {list(WINDOW_MAP.keys())}.")
    seconds = WINDOW_MAP[window]
    window_us = seconds * 1_000_000

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT (start_time_unix_us / %s) * %s as bucket_us,
               COUNT(*) as flow_count,
               SUM(packet_count) as packet_count,
               SUM(byte_count) as byte_count
        FROM flows
        GROUP BY bucket_us
        ORDER BY bucket_us ASC
        LIMIT 100;
    """, (window_us, window_us))
    rows = cur.fetchall()
    cur.close()
    conn.close()

    return jsonify({
        "window": window,
        "points": [{
            "timestampUnixUs": r["bucket_us"],
            "flowCount": r["flow_count"],
            "packetCount": r["packet_count"],
            "byteCount": r["byte_count"]
        } for r in rows]
    })


@traffic_bp.route('/traffic/top-talkers', methods=['GET'])
def get_top_talkers():
    limit = parse_int_param(request.args, 'limit', default=5, min_val=1, max_val=50)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT source_ip, SUM(byte_count) as total_bytes, COUNT(*) as flow_count
        FROM flows
        GROUP BY source_ip
        ORDER BY total_bytes DESC
        LIMIT %s;
    """, (limit,))
    rows = cur.fetchall()
    cur.close()
    conn.close()

    return jsonify([{
        "sourceIp": r["source_ip"],
        "totalBytes": r["total_bytes"],
        "flowCount": r["flow_count"]
    } for r in rows])


@traffic_bp.route('/flows', methods=['GET'])
def get_flows():
    page = parse_int_param(request.args, 'page', default=1, min_val=1)
    size = parse_int_param(request.args, 'size', default=20, min_val=1, max_val=100)
    src = request.args.get('src')
    dst = request.args.get('dst')
    protocol = request.args.get('protocol')
    port = request.args.get('port')

    if src:
        validate_ip(src, 'src')
    if dst:
        validate_ip(dst, 'dst')
    if protocol:
        protocol = validate_protocol(protocol)
    if port is not None:
        port = validate_port(port, 'port')

    query = "SELECT * FROM flows WHERE 1=1"
    count_query = "SELECT COUNT(*) FROM flows WHERE 1=1"
    params = []

    if src:
        query += " AND source_ip = %s"
        count_query += " AND source_ip = %s"
        params.append(src)
    if dst:
        query += " AND destination_ip = %s"
        count_query += " AND destination_ip = %s"
        params.append(dst)
    if protocol:
        query += " AND protocol = %s"
        count_query += " AND protocol = %s"
        params.append(protocol)
    if port is not None:
        query += " AND (source_port = %s OR destination_port = %s)"
        count_query += " AND (source_port = %s OR destination_port = %s)"
        params.extend([port, port])

    query += " ORDER BY start_time_unix_us DESC LIMIT %s OFFSET %s"
    offset = (page - 1) * size

    conn = get_db()
    cur = conn.cursor()
    cur.execute(count_query, tuple(params))
    total = cur.fetchone()["count"]

    cur.execute(query, tuple(params + [size, offset]))
    rows = cur.fetchall()
    cur.close()
    conn.close()

    return jsonify({
        "total": total,
        "page": page,
        "size": size,
        "flows": [{
            "id": r["id"],
            "startTimeUnixUs": r["start_time_unix_us"],
            "sourceIp": r["source_ip"],
            "destinationIp": r["destination_ip"],
            "sourcePort": r["source_port"],
            "destinationPort": r["destination_port"],
            "protocol": r["protocol"],
            "packetCount": r["packet_count"],
            "byteCount": r["byte_count"],
            "vlanIds": r.get("vlan_ids") or [],
            "icmpv6": r.get("icmpv6")
        } for r in rows]
    })