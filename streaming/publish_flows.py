"""Kafka producer: publish a flows JSONL file (importer output) to the flows topic."""

import argparse
import json
import logging
import os
import time
import uuid

from confluent_kafka import Producer

from streaming_detector import IMPORT_HEADER, parse_flow_event, reject_reason

log = logging.getLogger("netguard.publish")
MAX_REJECT_LOGS = 20


def main():
    parser = argparse.ArgumentParser(description="Publish NetGuard flows to Kafka")
    parser.add_argument("flows", help="flows JSONL file produced by the importer")
    parser.add_argument("--bootstrap", default=os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092"))
    parser.add_argument("--topic", default=os.environ.get("NETGUARD_FLOWS_TOPIC", "flows"))
    parser.add_argument("--rate", type=float, default=0,
                        help="max flows per second (0 = as fast as possible)")
    parser.add_argument("--import-id", default=os.environ.get("NETGUARD_IMPORT_ID"))
    args = parser.parse_args()

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    import_id = args.import_id or f"imp-{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}-{uuid.uuid4().hex[:6]}"
    log.info("import=%s publishing %s to topic '%s'", import_id, args.flows, args.topic)

    events = []
    rejected = 0
    with open(args.flows, encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
                reason = reject_reason(event)
            except json.JSONDecodeError as e:
                reason = f"invalid JSON ({e.msg})"
            if reason:
                rejected += 1
                if rejected <= MAX_REJECT_LOGS:
                    log.warning("import=%s rejected line %d of %s: %s", import_id, number, args.flows, reason)
                continue
            events.append(event)
    if rejected > MAX_REJECT_LOGS:
        log.warning("import=%s %d more rejected lines not logged", import_id, rejected - MAX_REJECT_LOGS)

    # Send in event-time order so the detector's time windows close correctly.
    events.sort(key=lambda e: e["flow"]["start_time_unix_us"])

    failed = 0

    def on_delivery(err, _msg):
        nonlocal failed
        if err is not None:
            failed += 1
            if failed <= MAX_REJECT_LOGS:
                log.error("import=%s delivery failed: %s", import_id, err)

    producer = Producer({
        "bootstrap.servers": args.bootstrap,
        "enable.idempotence": True,
        "linger.ms": 20,
        "logger": logging.getLogger("netguard.kafka"),
    })
    headers = [(IMPORT_HEADER, import_id.encode())]

    started = time.monotonic()
    for i, event in enumerate(events):
        if args.rate > 0:
            delay = started + i / args.rate - time.monotonic()
            if delay > 0:
                time.sleep(delay)
        while True:
            try:
                producer.produce(args.topic, key=event["flow"]["source_ip"],
                                 value=json.dumps(event), headers=headers, on_delivery=on_delivery)
                break
            except BufferError:
                producer.poll(0.5)  # local queue full - let it drain
        producer.poll(0)

    remaining = producer.flush(30)
    elapsed = time.monotonic() - started
    sent = len(events) - failed - remaining
    log.info("import=%s published %d flows, rejected %d, failed %d in %.2fs",
             import_id, sent, rejected, failed + remaining, elapsed)
    print(f"Published {sent} flows to '{args.topic}' in {elapsed:.2f}s "
          f"({sent / elapsed if elapsed else 0:.0f} flows/s); "
          f"rejected lines: {rejected}, failed: {failed + remaining}")
    if failed or remaining:
        log.error("import=%s %d flows were not delivered to the broker", import_id, failed + remaining)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
