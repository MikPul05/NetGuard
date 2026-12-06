import argparse
import json
import os
import time
import uuid

from confluent_kafka import OFFSET_END, Consumer


def main():
    parser = argparse.ArgumentParser(description="Collect detections with their Kafka timestamps")
    parser.add_argument("--topic", default="detections")
    parser.add_argument("--bootstrap", default=os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092"))
    parser.add_argument("--until", type=float, required=True, help="unix time to stop at")
    parser.add_argument("--out", default="/data/perf/detections.json")
    args = parser.parse_args()

    consumer = Consumer({
        "bootstrap.servers": args.bootstrap,
        "group.id": f"netguard-perf-{uuid.uuid4().hex[:8]}",
        "auto.offset.reset": "latest",
        "enable.auto.commit": False,
    })

    def on_assign(c, partitions):
        for p in partitions:
            p.offset = OFFSET_END
        c.assign(partitions)

    consumer.subscribe([args.topic], on_assign=on_assign)
    records = []
    print("collector ready", flush=True)
    while time.time() < args.until:
        for msg in consumer.consume(num_messages=500, timeout=0.5):
            if msg.error():
                continue
            try:
                d = json.loads(msg.value())
            except json.JSONDecodeError:
                continue
            records.append({
                "id": d.get("detectionId"),
                "type": d.get("type"),
                "kafka_ts_ms": msg.timestamp()[1],
                "received_ms": int(time.time() * 1000),
                "window_start_us": d.get("windowStartUnixUs"),
                "window_seconds": d.get("windowSeconds"),
            })
    consumer.close()
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(records, f)
    print(f"collected {len(records)} detections", flush=True)


if __name__ == "__main__":
    main()
