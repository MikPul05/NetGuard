import argparse
import json
import os
import random
import time

from confluent_kafka import Producer

NORMAL_SOURCES = [f"10.10.{i // 250}.{i % 250 + 1}" for i in range(2000)]
NORMAL_TARGETS = [f"10.20.{i // 250}.{i % 250 + 1}" for i in range(5000)]
NORMAL_PORTS = [443, 443, 443, 80, 80, 53]


def flow(src, dst, sport, dport, proto, packets, size, now_us, syn=1, ack=None):
    tcp = None
    if proto == 6:
        tcp = {"syn": syn, "ack": packets - 1 if ack is None else ack, "fin": 0, "rst": 0}
    return {
        "schema_version": 1,
        "event_type": "netguard.normalized_flow",
        "flow": {
            "source_ip": src, "destination_ip": dst,
            "source_port": sport, "destination_port": dport, "protocol": proto,
            "start_time_unix_us": now_us, "duration_us": random.randint(0, 200_000),
            "packet_count": packets, "byte_count": size, "vlan_ids": [],
            "icmpv6": None, "tcp_flag_counts": tcp,
        },
    }


def normal_flow(now_us):
    src = random.choice(NORMAL_SOURCES)
    dst = random.choice(NORMAL_TARGETS)
    port = random.choice(NORMAL_PORTS)
    if port == 53:
        return flow(src, dst, random.randint(1024, 65535), 53, 17, 1, random.randint(40, 120), now_us)
    packets = random.randint(4, 20)
    return flow(src, dst, random.randint(1024, 65535), port, 6, packets, packets * random.randint(80, 1400), now_us)


def attack_flows(kind, n):
    if kind == "PORT_SCAN":
        src = f"172.31.1.{n % 250 + 1}"
        return [lambda t, p=p: flow(src, "10.30.0.1", 40000 + p, 1000 + p, 6, 1, 60, t, syn=1, ack=0)
                for p in range(60)]
    if kind == "BRUTE_FORCE":
        src = f"172.31.2.{n % 250 + 1}"
        return [lambda t, i=i: flow(src, "10.30.0.2", 50000 + i, 22, 6, 8, 900, t)
                for i in range(40)]
    return [lambda t, i=i: flow(f"172.31.3.{i % 200 + 1}", "10.30.0.3", 30000 + i, 80, 6, 2, 120, t, syn=1, ack=0)
            for i in range(400)]


def main():
    parser = argparse.ArgumentParser(description="NetGuard load generator (synthetic flows -> Kafka)")
    parser.add_argument("--rate", type=int, default=5000)
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--topic", default="flows")
    parser.add_argument("--bootstrap", default=os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092"))
    parser.add_argument("--attack-every", type=int, default=20)
    parser.add_argument("--attack-start", type=int, default=35)
    parser.add_argument("--out", default="/data/perf/generator.json")
    args = parser.parse_args()

    producer = Producer({"bootstrap.servers": args.bootstrap, "linger.ms": 20,
                         "batch.num.messages": 10000, "queue.buffering.max.messages": 500000})
    kinds = ["PORT_SCAN", "BRUTE_FORCE", "DOS_DDOS"]
    attacks = []
    pending = []
    next_attack = args.attack_start
    sent = 0
    attack_sent = 0
    start = time.time()
    end = start + args.duration
    last_report = start

    while True:
        now = time.time()
        if now >= end:
            break
        elapsed = now - start
        if elapsed >= next_attack:
            kind = kinds[len(attacks) % len(kinds)]
            attacks.append({"type": kind, "at": now})
            pending.extend(attack_flows(kind, len(attacks)))
            next_attack += args.attack_every
        due = int(args.rate * elapsed) - sent
        now_us = int(now * 1_000_000)
        for _ in range(max(0, due)):
            event = normal_flow(now_us)
            while True:
                try:
                    producer.produce(args.topic, key=event["flow"]["source_ip"], value=json.dumps(event))
                    break
                except BufferError:
                    producer.poll(0.05)
            sent += 1
        burst = pending[:50]
        pending = pending[50:]
        for make in burst:
            event = make(now_us)
            producer.produce(args.topic, key=event["flow"]["source_ip"], value=json.dumps(event))
            attack_sent += 1
        producer.poll(0)
        if now - last_report >= 10:
            print(f"t={elapsed:5.0f}s sent={sent} rate={sent / elapsed:,.0f}/s attacks={len(attacks)}", flush=True)
            last_report = now
        time.sleep(0.01)

    left = producer.flush(60)
    finished = time.time()
    stats = {
        "target_rate": args.rate,
        "start": start,
        "end": end,
        "finished": finished,
        "sent_normal": sent,
        "sent_attack": attack_sent,
        "undelivered": left,
        "achieved_rate": sent / (end - start),
        "attacks": attacks,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(stats, f)
    print(json.dumps({k: v for k, v in stats.items() if k != "attacks"}), flush=True)


if __name__ == "__main__":
    main()
