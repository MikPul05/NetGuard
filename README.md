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
- Flows are keyed by source IP, so source-based rules (port scan, brute force, connection pattern, statistical) scale across instances of one consumer group, while the destination-based DoS rule needs all flows. Compose therefore runs `detector` (scope `source`, `DETECTOR_REPLICAS` instances sharing the partitions) and `detector-dst` (scope `destination`, own consumer group). Up to 3 source instances are useful (3 partitions).
- Offsets are committed after each run; after a restart the history buffer starts empty, so windows in progress at the time of the restart may be missed.
- The importer still writes JSONL first and `publish` sends it to Kafka; a native Kafka producer in C++ (librdkafka) can replace that step later.

## Deployment (full platform)

Requirements: Docker with Compose v2 (Docker Desktop on Windows/macOS, WSL integration enabled on WSL), Python 3.10+ on the host for the test scripts.

```bash
cp .env.example .env          # set POSTGRES_PASSWORD; .env is never committed
docker compose up -d --build --wait
```

| Service | URL / role |
|---|---|
| `frontend` | dashboard: http://localhost:5173 |
| `api` | REST API: http://localhost:5000 (`/health`) |
| `kafka-ui` | broker UI: http://localhost:8080 |
| `db` | PostgreSQL 15, `localhost:5432`, schema from `backend/init.sql` |
| `consumer` | persists `flows` and `detections` into PostgreSQL; `CONSUMER_REPLICAS` instances (default 2) in one consumer group |
| `detector` | streaming detection, source-based rules + statistical method; `DETECTOR_REPLICAS` instances (default 2) in consumer group `netguard-detector` |
| `detector-dst` | streaming detection, destination-based DoS rule; consumer group `netguard-detector-dst` |

Stop: `docker compose down` (data kept) or `docker compose down -v` (database and Kafka data deleted).

## Configuration

| Where | What |
|---|---|
| `.env` | database credentials (`POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`), `CONSUMER_REPLICAS`, `DETECTOR_REPLICAS` |
| `detection_engine/config.toml` | detection rules, time windows, statistical method thresholds |
| `docker-compose.yml` | ports, service dependencies, restart policies, log rotation (10 MB x 3 files per container) |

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
| `python3 tests/resilience.py` | NFR03/NFR04: killed consumer instance, killed detector instance, detection down/restart, Kafka restart, DB restart, duplicate and delayed messages | stack must be startable; adds test rows to the database |
| `python3 tests/perf.py` | NFR01/NFR02: 5000 flows/s for 300 s, detector throughput, p95 latency, CPU and memory per container | `--rate`, `--duration`, `--drain`, `--mem-abort-mb`; raw samples saved as CSV |
| `python3 tests/security.py` | NFR06 / sec. 12: authentication, operator vs admin authorization, input validation, SQL injection, rate limiting, login brute force, CORS, secrets in the repo, pip-audit and npm audit | demo credentials overridable with `NETGUARD_ADMIN_USER/PASSWORD`, `NETGUARD_OPERATOR_USER/PASSWORD`; `--skip-audit` offline; restores `backend/config.toml` |
| `cd detection_engine && pytest` | NFR07: unit tests of windows, rules, statistical method, combiner, config loader | needs `pip install pytest`; also run in CI |
| `cd frontend && npm test` | NFR07: dashboard unit and component tests (vitest) | also run in CI |
| `docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:v8.18.4 detect --no-git --source /repo --config /repo/.gitleaks.toml` | TC-31: secret scan (default gitleaks rules + PostgreSQL URLs with inline passwords) | also run in CI on files and git history |

CI (`.github/workflows/ci.yml`) runs on every push and pull request: frontend lint, tests with coverage and build; detection unit tests with coverage per core module (Test Plan target 75 %); secret scan; system, resilience and security tests on the full Compose stack. The performance test runs on demand (Actions -> CI -> Run workflow -> `perf`). Every test report records the hardware and Docker resources it ran on.
| `python3 tests/trace.py [detection_id]` | NFR08/F15: follows one detection from input through detector and consumer logs to the stored alert | defaults to the latest detection |
| `python3 backend/tests/smoke_test.py` | quick check that every API endpoint answers | |
