### Current Implementation:
- reading PCAP and PCAPNG files
- support for Ethernet frames with stacked VLAN tags, including 802.1Q and QinQ
- identifying IPv4 and IPv6 packets from EtherType
- validation of headers for Ethernet, IPv4, IPv6, TCP, UDP and ICMPv6
- packet grouping into directional flows, with keeping VLAN IDs and ICMPv6 message details 
- normalizing flow data
- writing the normalized flows as JSONL, with one JSON object per line


### Current Limitations:
- Handling of fragmented IPv4 and IPv6 packets
- IPv6 packets with unsupported header values are skipped
- ICMPv6 validation is limited to the common header and the additional fields currently decoded for Echo Request and Echo Reply messages

### JSONL output format

The program currently outputs a JSONL file with the following structures

#### Example TCP flow:
```json
{
  "schema_version": 1,
  "event_type": "netguard.normalized_flow",
  "flow": {
    "source_ip": "192.168.1.10",
    "destination_ip": "203.0.113.20",
    "source_port": 51514,
    "destination_port": 443,
    "protocol": 6,
    "start_time_unix_us": 1760000000000000,
    "duration_us": 250000,
    "packet_count": 10,
    "byte_count": 6400,
    "vlan_ids": [],
    "icmpv6": null,
    "tcp_flag_counts": {
      "syn": 1,
      "ack": 8,
      "fin": 1,
      "rst": 0
    }
  }
}
```



- schema_version -  Version of the JSON data contract. The current version is 1. Adding new optional fields is okay for the same version. Changing the structure making it backwards incompatible requires new incremented version
- event_type - identification of the type of record. Just in case if we want check/categorize for event types
- source_ip, destination_ip - Source and destination IP addresses for this direction of the flow. The reverse direction is a separate flow 
- source_port, destination_port - Source and destination ports for TCP and UDP, ICMPv6 doesnt have ports, therefore they are 0s
- protocol - IP protocol number: 6 for TCP, 17 for UDP and 58 for ICMPv6
- start_time_unix_us - Timestamp of the first packet, in microseconds since the Unix epoch
- duration_us - Flow duration in microseconds
- packet_count - Number of packets included in the flow
- byte_count - Sum of IP packet lengths, including IP headers and IPv6 extension headers, but excluding Ethernet and VLAN headers
- vlan_ids - VLAN IDs in outer-to-inner tag order. An untagged packet has an empty list 
- icmpv6 - Present for ICMPv6 flows. Contains `type` and `code`. `identifier` is present for Echo request and reply and is NULL for other message types. Otherwise `icmpv6` is null.
- tcp_flag_counts - For TCP, counts packets that contain each listed flag. A packet may increment more than one count. We can add more flags if needed. For UDP or ICMPv6, this field is null

New fields can be easily added while keeping existing field names, types, and units unchanged \
You can ignore the fields that you dont need \
Changes that break compatibility, like i said, will require a new schema_version




## Running with Docker

The image builds the C++ importer and bundles it with the Python detection engine, so nothing (libpcap, RapidJSON, vcpkg, Python) has to be installed on the host.

```bash
# build the image
docker compose build

# put your capture in ./data, then run the whole pipeline (PCAP -> flows -> detections)
cp capture.pcap data/
docker compose run --rm netguard pipeline capture.pcap
# results: data/out/flows.jsonl and data/out/detections.jsonl
```

Individual steps:

```bash
docker compose run --rm netguard extract  capture.pcap flows.jsonl
docker compose run --rm netguard detect   flows.jsonl --out detections.jsonl
docker compose run --rm netguard evaluate flows.jsonl labels.csv
docker compose run --rm netguard demo      # engine on the bundled sample flows
docker compose run --rm netguard help
```

All paths are relative to `./data` (mounted as `/data` in the container). The bundled `detection_engine/config.toml` is used by default; to use your own, put it in `./data` and pass `--config config.toml`.

Without Compose:

```bash
docker build -t netguard .
docker run --rm -v "$PWD/data:/data" netguard pipeline capture.pcap
```

## Streaming with Kafka

`docker compose up` starts the message broker and the streaming part of the platform:

| Service | What it does |
|---|---|
| `kafka` | Apache Kafka 3.9 (KRaft, single node). Inside Docker: `kafka:9092`, from the host: `localhost:9094` |
| `kafka-init` | creates topics `flows` and `detections` (3 partitions each), then exits |
| `kafka-ui` | web UI for topics and messages: http://localhost:8080 |
| `detector` | consumes `flows`, runs the detection engine, publishes to `detections` and appends to `data/stream/detections.jsonl` |

```bash
docker compose up -d --build                         # start Kafka + detector
cp capture.pcap data/
docker compose run --rm netguard stream capture.pcap  # PCAP -> importer -> topic "flows"
docker compose logs -f detector                      # watch detections arrive
```

Other commands:

```bash
docker compose run --rm netguard publish flows.jsonl --rate 5000   # replay a flows file at 5000 flows/s
docker compose down        # stop everything (Kafka data is kept in a volume)
docker compose down -v     # stop and delete Kafka data
```

How the detector works: flows are kept in a sliding event-time buffer (180 s by default) and re-evaluated by the batch engine every 2 s. A detection is published only once its time window has closed (5 s grace period for late flows); when no new flows arrive for 5 s, remaining open windows are flushed. Detection IDs are deterministic UUIDs, so the same detection always gets the same ID.

Current limitations:
- Run a single `detector` instance for now. Flows are keyed by source IP, so with several instances each one would only see part of the traffic per destination (DoS rule).
- Offsets are committed after each run; after a restart the history buffer starts empty, so windows in progress at the time of the restart may be missed.
- The importer still writes JSONL first and `publish` sends it to Kafka; a native Kafka producer in C++ (librdkafka) can replace that step later.

## Deployment (full platform)

Requirements: Docker with Compose v2 (Docker Desktop on Windows/macOS, WSL integration enabled on WSL), Python 3.10+ on the host for the test scripts.

```bash
cp .env.example .env          # set POSTGRES_PASSWORD, ADMIN_PASSWORD and SECRET_KEY; .env is never committed
docker compose up -d --build --wait
```

| Service | URL / role |
|---|---|
| `frontend` | dashboard: http://localhost:5173 |
| `api` | REST API: http://localhost:5000 (`/health`) |
| `kafka-ui` | broker UI: http://localhost:8080 |
| `db` | PostgreSQL 15, `localhost:5432` |
| `migrate` | applies database migrations from `backend/migrations/`, then exits; `api`, `consumer` and `seed` start after it |
| `consumer` | persists `flows` and `detections` into PostgreSQL; `CONSUMER_REPLICAS` instances (default 2) in one consumer group |
| `detector` | streaming detection engine (single instance, see limitations above) |

Stop: `docker compose down` (data kept) or `docker compose down -v` (database and Kafka data deleted).

## Database migrations

The schema lives in `backend/migrations/` as numbered SQL files (`001_initial.sql`, `002_...`).
On every `docker compose up` the `migrate` service applies the files that are not yet listed in the
`schema_migrations` table, each in its own transaction; a failing file is rolled back and stops the
start-up of `api` and `consumer`. Databases created before migrations existed are detected and marked
as `001_initial` (baseline), so nobody has to delete their data volume after a schema change.

To change the schema, add a new file with the next number (e.g. `004_add_alert_notes.sql`), use
`IF NOT EXISTS` where possible, and never edit a file that has already been applied.

## Logs and correlation IDs

Every component logs `timestamp LEVEL component: message` (`docker compose logs <service>`).
Each import (`extract`, `stream`, `publish`, `pipeline`) gets an ID such as `imp-20261208T094002-17b108`
that is printed by the importer, sent as a Kafka header with every flow, logged by the detector with each
detection, stored in `detections.input_source.importIds` and logged by the consumer. Import start, result
and failure cause are also appended to `data/logs/imports.log`, because the one-off import container
disappears after it finishes. Rejected messages are logged with topic, partition, offset, import ID and reason.

```bash
python3 tests/trace.py --import-id imp-20261208T094002-17b108   # whole import
python3 tests/trace.py <detection-id>                          # one detection
```

## Configuration

| Where | What |
|---|---|
| `.env` | database credentials (`POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`), `CONSUMER_REPLICAS`, admin login (`ADMIN_PASSWORD`, `SECRET_KEY` - see below), `DETECTOR_API_TOKEN` (read-only token the detectors use to fetch the detection config from the API) |
| `detection_engine/config.toml` | detection rules, time windows, statistical method thresholds |
| `docker-compose.yml` | ports, service dependencies, restart policies, log rotation (10 MB x 3 files per container) |

### Admin login

The Configuration page (detection settings and data sources) requires the single administrator account;
all monitoring pages stay open.

- Username: `admin`, password: `ADMIN_PASSWORD` from `.env`.
- `SECRET_KEY` in `.env` signs the login tokens - use a long random string,
  e.g. `python -c "import secrets; print(secrets.token_hex(32))"`. Changing it logs everyone out.
- A login is valid for 8 hours (until the browser tab is closed); **Log out** on the page ends it in the browser.
- API: `POST /auth/login` `{username, password}` returns `{token}`; send it as `Authorization: Bearer <token>`.
  `GET`/`PUT /config/detection` and `GET /sources/` answer `401` without a valid token.

## Demo

```bash
docker compose up -d --build --wait
cp detection_engine/sample_data/test_attacks.pcap data/
docker compose run --rm netguard stream test_attacks.pcap
```

After a few seconds the dashboard shows the detected port scan, brute force, DoS and anomaly alerts.
Sample data without Kafka: `docker compose run --rm seed`.

## Testing

All test scripts run from the repository root and write a report to `tests/reports/` with the columns
test case / conditions / expected result / actual result / PASS-FAIL / comments.

| Command | Covers | Notes |
|---|---|---|
| `python3 tests/e2e.py` | system test: PCAP -> broker -> detection -> database -> API -> dashboard, F01-F15 checks, detection quality metrics | **wipes local data** (`down -v`); use `--no-reset` to keep it |
| `python3 tests/resilience.py` | NFR03/NFR04, TC-16, TC-26: killed consumer instance, killed detector instance, detection down/restart, Kafka restart, DB restart, duplicate and delayed messages, data and configuration after DB restart/re-creation and API restart | stack must be startable; adds test rows to the database |
| `python3 tests/perf.py` | NFR01/NFR02 (TC-22, TC-23): 5000 flows/s for 300 s, detector throughput, p95 latency, CPU and memory per container | `--rate`, `--duration`, `--drain`, `--mem-abort-mb`; detectors are restarted first (`--keep-detector-state` to skip); raw samples saved as CSV |
| `python3 tests/perf.py --duration 180 --kill-at 60 --restart-after 30` | TC-25: one detector instance killed under load: takeover, backlog recovery time, message loss, attacks detected after the kill, rejoin | report `failover-*.md` |
| `python3 tests/scaling.py` | TC-24 / NFR03: same input with 1 and 2 detector instances, work distribution and identical detection IDs | restores the configured number of instances afterwards |
| `python3 tests/input_validation.py` | TC-02: importer with empty/truncated/random/text/missing captures, malformed and invalid flow records, junk messages on both topics, components keep running | creates files in `data/badinput/` |
| `python3 tests/security.py` | NFR06 / sec. 12: admin authentication and authorization, input validation, SQL injection, rate limiting, login brute force, CORS, secrets in the repo, pip-audit and npm audit | admin password read from `.env` (override with `NETGUARD_ADMIN_USER/PASSWORD`); `--skip-audit` offline; restores `backend/config.toml` |
| `python3 tests/trace.py [detection_id]` / `--import-id ID` | NFR08/F15: follows one detection or one whole import through importer, detector and consumer logs to the stored alerts | defaults to the latest detection |
| `python3 tests/functional.py` | Test Plan 8.2 use cases end to end: import, view live traffic, view alerts, view detection details, filter history, configure rules (a raised threshold stops the port-scan detection, restoring it brings it back) | restores `backend/config.toml` afterwards |
| `python3 tests/observability.py` | TC-33 / NFR08: correlation ID from import to stored detection, failed import and instance failure diagnosable from logs, structured log lines | |
| `python3 tests/migrations.py` | database migrations: empty database, upgrade of an old database without data loss, re-run, failing migration rolled back | uses temporary databases, dropped afterwards |
| `python3 backend/tests/smoke_test.py` | quick check that every API endpoint answers | |
