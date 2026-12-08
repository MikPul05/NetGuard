import argparse
import os
import sys

from confluent_kafka import Producer


def main():
    parser = argparse.ArgumentParser(description="Produce JSON lines from stdin to a Kafka topic")
    parser.add_argument("topic")
    parser.add_argument("--bootstrap", default=os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092"))
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--import-id", help="value of the netguard-import-id header")
    parser.add_argument("--key", help="message key (same key -> same partition)")
    args = parser.parse_args()

    lines = [l.strip() for l in sys.stdin if l.strip()]
    producer = Producer({"bootstrap.servers": args.bootstrap})
    for _ in range(args.repeat):
        for line in lines:
            headers = [("netguard-import-id", args.import_id.encode())] if args.import_id else None
            producer.produce(args.topic, key=args.key.encode() if args.key else None,
                             value=line.encode(), headers=headers)
    left = producer.flush(30)
    print(f"Produced {len(lines) * args.repeat - left} messages to {args.topic}")
    sys.exit(1 if left else 0)


if __name__ == "__main__":
    main()
