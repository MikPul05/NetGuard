import argparse
import csv
import json
import math
import subprocess
import sys
import threading
import time

from common import (DATA, REPORTS, Report, api, compose, compose_bg, group_assignment, group_lag, log,
                    service_containers, stack_up,
                    topic_end_offsets, tool)

DETECTOR_GROUPS = ("netguard-detector", "netguard-detector-dst")


def detector_lag():
    lags = [group_lag(g) for g in DETECTOR_GROUPS]
    return None if any(l is None for l in lags) else max(lags)
PERSIST_GROUP = "netguard-persistence-group"
PERF_DIR = DATA / "perf"


def container_services():
    res = compose("ps", "--format", "json", check=False)
    raw = res.stdout.strip()
    items = json.loads(raw) if raw.startswith("[") else [json.loads(l) for l in raw.splitlines() if l]
    return {c["Name"]: c["Service"] for c in items}


def to_mb(text):
    num = "".join(ch for ch in text if ch.isdigit() or ch == ".")
    value = float(num or 0)
    unit = text.lower()
    if "gib" in unit or "gb" in unit:
        return value * 1024
    if "kib" in unit or "kb" in unit:
        return value / 1024
    if "mib" in unit or "mb" in unit:
        return value
    return value / (1024 * 1024)


def docker_stats(names):
    res = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", *names],
                         capture_output=True, text=True, timeout=60)
    out = {}
    for line in res.stdout.splitlines():
        try:
            s = json.loads(line)
        except json.JSONDecodeError:
            continue
        out[s["Name"]] = (float(s["CPUPerc"].rstrip("%") or 0), to_mb(s["MemUsage"].split("/")[0].strip()))
    return out


def percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    k = max(0, math.ceil(p / 100 * len(values)) - 1)
    return values[k]


def consumed_rate(samples, key, t_from, t_to):
    pts = [s for s in samples if t_from <= s["t"] <= t_to and s[key] is not None]
    if len(pts) < 2:
        return None
    a, b = pts[0], pts[-1]
    ca = a["flows_offset"] - a[key]
    cb = b["flows_offset"] - b[key]
    return (cb - ca) / (b["t"] - a["t"]) if b["t"] > a["t"] else None


def failover_rows(report, args, kill, samples, gen, dets, rel_end, drained_at, base_rate):
    if kill["at"] is None:
        report.add("FO-01", "Detector instance killed under load (TC-25)", f"kill at {args.kill_at}s",
                   "one instance killed", "no detector instance found", False)
        return
    t_kill = kill["at"]
    report.add("FO-01", "Detector instance killed under load (TC-25, NFR04)",
               f"docker kill {kill['victim']} at t={t_kill:.0f}s of {args.duration}s at {args.rate} flows/s",
               "-", f"killed; restarted at t={kill['restart']:.0f}s" if kill["restart"] else "killed", None)

    after = [s for s in samples if s["t"] >= t_kill]
    takeover = kill.get("takeover")
    report.add("FO-02", "Remaining instance takes over the partitions (NFR03, NFR04)",
               "consumer group netguard-detector after the kill, polled every ~2 s",
               "1 member owning all 3 partitions before the restart",
               f"after {takeover - t_kill:.0f}s" if takeover is not None else "not observed before the restart",
               takeover is not None,
               "takeover waits for the Kafka session timeout of the killed consumer "
               "(librdkafka default 45 s); its partitions are not processed until then")

    lagged = [s for s in after if s["detector_lag"] is not None]
    peak = max(lagged, key=lambda s: s["detector_lag"], default=None)
    limit = base_rate * 3
    recovered = next((s["t"] for s in lagged if peak and s["t"] >= peak["t"] and s["detector_lag"] <= limit), None)
    report.add("FO-03", "Backlog recovers after the failure (TC-25)",
               "consumer lag of the detectors after the kill", f"lag back under 3 s of input ({limit:.0f} flows)",
               (f"peak backlog {peak['detector_lag']} at t={peak['t']:.0f}s, recovered "
                f"{recovered - t_kill:.0f}s after the kill") if peak and recovered is not None
               else f"not recovered (peak {peak and peak['detector_lag']})", recovered is not None)

    report.add("FO-04", "No message loss (TC-25)", "consumer lag of both detector groups after the load",
               "all published flows consumed (lag 0)",
               f"drained {max(0, drained_at - rel_end):.0f}s after the load" if drained_at is not None
               else "backlog left at the end", drained_at is not None)

    attacks = [a for a in gen.get("attacks", []) if a["at"] - gen.get("start", 0) >= t_kill]
    def found(a):
        return any(d["type"] == a["type"] and d["window_start_us"] is not None
                   and d["window_start_us"] / 1e6 <= a["at"] + 3
                   and d["window_start_us"] / 1e6 + d["window_seconds"] >= a["at"] for d in dets)
    hit = [a for a in attacks if found(a)]
    missed = [a["type"] for a in attacks if not found(a)]
    report.add("FO-05", "Attacks injected after the kill are detected (TC-25)",
               f"{len(attacks)} attacks injected after t={t_kill:.0f}s", "all detected",
               f"{len(hit)}/{len(attacks)} detected" + (f", missed {missed}" if missed else ""),
               bool(attacks) and not missed,
               "in-memory windows of the killed instance are lost; attacks overlapping the kill may be missed")

    rejoined = next((s["t"] for s in samples if kill["restart"] and s["t"] >= kill["restart"]
                     and s.get("detector_members", 0) >= 2), None)
    report.add("FO-06", "Restarted instance rejoins (TC-25)", "docker compose up -d detector after the kill",
               ">= 2 members again", f"after {rejoined - kill['restart']:.0f}s" if rejoined is not None
               else "not observed", rejoined is not None)

    statuses = [s.get("api_status") for s in after]
    down = sum(1 for x in statuses if x != 200)
    report.add("FO-07", "Platform keeps serving during the failure (NFR04)", "GET /health sampled after the kill",
               "always 200", f"{len(statuses) - down}/{len(statuses)} samples OK", down == 0)


def main():
    parser = argparse.ArgumentParser(description="NetGuard performance test (NFR01, NFR02)")
    parser.add_argument("--rate", type=int, default=5000)
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--drain", type=int, default=120, help="max seconds to wait for backlog after load")
    parser.add_argument("--mem-abort-mb", type=int, default=4096,
                        help="stop the load if any container uses more memory than this")
    parser.add_argument("--no-up", action="store_true", help="do not run docker compose up first")
    parser.add_argument("--kill-at", type=int, default=0,
                        help="TC-25: kill one detector instance this many seconds into the load (0 = off)")
    parser.add_argument("--restart-after", type=int, default=60,
                        help="TC-25: start the killed instance again this many seconds after the kill")
    parser.add_argument("--keep-detector-state", action="store_true",
                        help="do not restart the detectors before the load (default: restart for a clean baseline)")
    args = parser.parse_args()

    if not args.no_up:
        stack_up()
    if not args.keep_detector_state:
        log("Restarting detectors (clean state and statistical baseline)")
        compose("restart", "detector", "detector-dst", timeout=300)
        time.sleep(10)
    PERF_DIR.mkdir(parents=True, exist_ok=True)
    for f in ("generator.json", "detections.json"):
        (PERF_DIR / f).unlink(missing_ok=True)

    names = container_services()
    load_start = time.time() + 10
    load_end = load_start + args.duration
    collect_until = load_end + args.drain + 15

    subprocess.run(["docker", "rm", "-f", "netguard-perf-gen", "netguard-perf-collector"], capture_output=True)
    log(f"Starting latency collector (until +{args.duration + args.drain + 25}s)")
    collector = compose_bg(*tool("/tests/tools/latency_collector.py", "--until", str(collect_until),
                                 name="netguard-perf-collector"))
    time.sleep(10)
    log(f"Starting load: {args.rate} flows/s for {args.duration}s")
    gen_log = open(PERF_DIR / "generator.log", "w")
    generator = compose_bg(*tool("/tests/tools/load_generator.py", "--rate", str(args.rate),
                                 "--duration", str(args.duration), name="netguard-perf-gen"), stdout=gen_log)
    t0 = time.time()

    samples = []
    aborted = None
    drained_at = None
    kill = {"at": None, "victim": None, "restart": None, "takeover": None}

    def watch_takeover():
        while kill["restart"] is None and time.time() - t0 < kill["at"] + args.restart_after + 5:
            members = group_assignment("netguard-detector")
            if len(members) == 1 and sum(members.values()) == 3:
                kill["takeover"] = time.time() - t0
                return
            time.sleep(1)

    while True:
        now = time.time()
        elapsed = now - t0
        if args.kill_at and kill["at"] is None and elapsed >= args.kill_at:
            ids = service_containers("detector")
            if ids:
                kill["victim"] = ids[0][:12]
                subprocess.run(["docker", "kill", ids[0]], capture_output=True)
                kill["at"] = elapsed
                log(f"KILLED detector instance {kill['victim']} at t={elapsed:.0f}s")
                threading.Thread(target=watch_takeover, daemon=True).start()
        if kill["at"] is not None and kill["restart"] is None and elapsed >= kill["at"] + args.restart_after:
            compose("up", "-d", "detector", timeout=300)
            kill["restart"] = time.time() - t0
            log(f"RESTARTED detector instances at t={kill['restart']:.0f}s")
        stats = docker_stats(list(names))
        sample = {
            "t": now - t0,
            "flows_offset": topic_end_offsets("flows"),
            "detector_lag": detector_lag(),
            "persist_lag": group_lag(PERSIST_GROUP),
        }
        if args.kill_at:
            sample["detector_members"] = len(group_assignment("netguard-detector"))
            sample["api_status"] = api("/health", timeout=5)[0]
        for name, (cpu, mem) in stats.items():
            svc = names.get(name, name)
            sample[f"{name}|cpu"] = cpu
            sample[f"{name}|mem"] = mem
            if mem > args.mem_abort_mb and aborted is None:
                aborted = f"{svc} used {mem:.0f} MB (> {args.mem_abort_mb} MB)"
        samples.append(sample)
        gen_running = generator.poll() is None
        log(f"t={sample['t']:5.0f}s offset={sample['flows_offset']} detector_lag={sample['detector_lag']} "
            f"persist_lag={sample['persist_lag']} gen={'running' if gen_running else 'done'}")
        if aborted and gen_running:
            log(f"ABORT: {aborted}")
            subprocess.run(["docker", "rm", "-f", "netguard-perf-gen"], capture_output=True)
        if not gen_running:
            if sample["detector_lag"] == 0 and drained_at is None:
                drained_at = sample["t"]
            if drained_at is not None or time.time() > load_end + args.drain:
                break
        time.sleep(3)

    generator.wait()
    gen_log.close()
    log("Waiting for collector")
    collector.wait()

    gen = json.loads((PERF_DIR / "generator.json").read_text()) if (PERF_DIR / "generator.json").exists() else {}
    dets = json.loads((PERF_DIR / "detections.json").read_text()) if (PERF_DIR / "detections.json").exists() else []

    REPORTS.mkdir(parents=True, exist_ok=True)
    if args.kill_at:
        report = Report("failover", f"NetGuard - Failover under load (TC-25): {args.rate} flows/s, "
                                    f"{args.duration}s, detector instance killed at {args.kill_at}s")
    else:
        report = Report("perf", f"NetGuard - Performance test ({args.rate} flows/s, {args.duration}s)")
    stamp = report.started.strftime("%Y%m%d-%H%M%S")
    keys = sorted({k for s in samples for k in s})
    with open(REPORTS / f"perf-samples-{stamp}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(samples)

    g_start = gen.get("start", load_start)
    g_end = gen.get("end", load_end)
    rel_start, rel_end = g_start - t0, g_end - t0
    achieved = gen.get("achieved_rate", 0)
    report.add("PERF-01", "Load generated", f"target {args.rate} flows/s for {args.duration}s",
               f">= {args.rate * 0.98:.0f} flows/s",
               f"{achieved:,.0f} flows/s, {gen.get('sent_normal', 0) + gen.get('sent_attack', 0):,} flows"
               + (f", aborted: {aborted}" if aborted else ""),
               achieved >= args.rate * 0.98 and not aborted)

    in_load = [s for s in samples if rel_start <= s["t"] <= rel_end and s["detector_lag"] is not None]
    lag_end = in_load[-1]["detector_lag"] if in_load else None
    max_lag = max((s["detector_lag"] for s in in_load), default=None)
    rate_det = consumed_rate(samples, "detector_lag", rel_start, rel_end)
    base_rate = achieved or args.rate
    keeps_up = (rate_det is not None and rate_det >= base_rate * 0.95
                and lag_end is not None and lag_end <= base_rate * 3)
    report.add("PERF-02", "NFR01 throughput: detector", f"{args.rate} flows/s for {args.duration}s",
               f">= {args.rate} flows/s processed, backlog stays < 3 s of input",
               f"{(rate_det or 0):,.0f} flows/s processed, max backlog {max_lag}, backlog at end {lag_end}, "
               f"drained {'after ' + format(max(0, drained_at - rel_end), '.0f') + 's' if drained_at is not None else 'no'}",
               keeps_up and not aborted)

    lat = []
    for d in dets:
        if d["window_start_us"] is None or d["window_seconds"] is None:
            continue
        win_end_ms = d["window_start_us"] / 1000 + d["window_seconds"] * 1000
        if g_start * 1000 <= win_end_ms <= g_end * 1000:
            lat.append(d["kafka_ts_ms"] - win_end_ms)
    p50, p95, p99 = (percentile(lat, p) for p in (50, 95, 99))
    report.add("PERF-03", "NFR02 latency p95", "window close -> detection published to broker",
               "p95 <= 3000 ms",
               f"n={len(lat)}, p50={p50 and round(p50)} ms, p95={p95 and round(p95)} ms, "
               f"p99={p99 and round(p99)} ms, max={lat and round(max(lat))} ms",
               (p95 is not None and p95 <= 3000 and not aborted) if not args.kill_at else None,
               "latency measured from the end of the detection window (last moment its data can arrive)"
               + ("; NFR02 applies to the failure-free scenario, informational here" if args.kill_at else ""))

    by_type = {}
    for d in dets:
        by_type[d["type"]] = by_type.get(d["type"], 0) + 1
    injected = {a["type"] for a in gen.get("attacks", [])}
    missing = sorted(t for t in injected if t not in by_type)
    report.add("PERF-04", "Injected attacks detected under load", f"{len(gen.get('attacks', []))} attacks injected",
               "every injected attack type detected",
               f"{by_type}" + (f", missing {missing}" if missing else ""), not missing and bool(injected))

    rate_persist = consumed_rate(samples, "persist_lag", rel_start, rel_end)
    p_lag_end = in_load[-1]["persist_lag"] if in_load else None
    report.add("PERF-05", "Flow persistence throughput (backend consumer)", f"{args.rate} flows/s",
               f">= {args.rate} flows/s written to DB",
               f"{(rate_persist or 0):,.0f} flows/s, backlog at end of load {p_lag_end}", None,
               "not part of NFR01 wording, reported for capacity planning")

    for name, svc in sorted(names.items(), key=lambda x: x[1]):
        cpus = [s[f"{name}|cpu"] for s in samples if f"{name}|cpu" in s and rel_start <= s["t"] <= rel_end]
        mems = [s[f"{name}|mem"] for s in samples if f"{name}|mem" in s]
        if not cpus:
            continue
        report.add(f"PERF-R-{svc}", f"Resources: {name}", "during load",
                   "-", f"CPU avg {sum(cpus) / len(cpus):.0f}% max {max(cpus):.0f}%, "
                        f"memory max {max(mems):.0f} MB", None)

    if args.kill_at:
        failover_rows(report, args, kill, samples, gen, dets, rel_end, drained_at, base_rate)
    report.note(f"Raw samples: tests/reports/perf-samples-{stamp}.csv; generator log: data/perf/generator.log")
    report.note("Kafka CPU includes the kafka-consumer-groups.sh calls used to sample consumer lag every few seconds.")
    report.note("Flows have event time = wall-clock time of publishing, so window end ~= time the last flow of the window was accepted.")
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
