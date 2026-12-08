"""Incremental (streaming) wrapper around the batch detection engine.

This module has no Kafka dependency so it can be unit-tested on its own.
"""

import ipaddress
import os
import sys
import time
import uuid
from pathlib import Path

ENGINE_DIR = Path(os.environ.get(
    "NETGUARD_ENGINE_DIR",
    Path(__file__).resolve().parent.parent / "detection_engine",
))
sys.path.insert(0, str(ENGINE_DIR))

from combiner import build_output, combine, same_activity  # noqa: E402
from flow_reader import SUPPORTED_SCHEMA_VERSION, is_connection_attempt  # noqa: E402
from rules import DESTINATION_RULES, SOURCE_RULES, apply_rules, enabled_rules  # noqa: E402
from statistical import RollingBaseline, score_windows  # noqa: E402
from windows import (add_to_destination, add_to_source, finalize_destination,  # noqa: E402
                     finalize_source, new_destination_acc, new_source_acc, window_start)

US = 1_000_000
SCOPES = ("all", "source", "destination")
# Fixed namespace -> the same detection always gets the same ID (idempotent).
DETECTION_NAMESPACE = uuid.UUID("6f1c3a52-6a1e-4c9e-9d3b-2f6f3f8f0a11")


def parse_flow_event(raw):
    """Return the flow dict from a JSON event, or None if it is invalid."""
    if not isinstance(raw, dict):
        return None
    if raw.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        return None
    flow = raw.get("flow")
    if not isinstance(flow, dict) or "start_time_unix_us" not in flow:
        return None
    return flow


IMPORT_HEADER = "netguard-import-id"


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def flow_value_problem(flow):
    for key in ("source_ip", "destination_ip"):
        try:
            ipaddress.ip_address(flow.get(key))
        except (TypeError, ValueError):
            return f"{key} {flow.get(key)!r} is not a valid IP address"
    for key in ("source_port", "destination_port"):
        v = flow.get(key)
        if v is not None and not (_int(v) and 0 <= v <= 65535):
            return f"{key} {v!r} is not a port number 0-65535"
    if not (_int(flow.get("protocol")) and 0 <= flow["protocol"] <= 255):
        return f"protocol {flow.get('protocol')!r} is not an IP protocol number 0-255"
    if not (_int(flow.get("start_time_unix_us")) and flow["start_time_unix_us"] > 0):
        return f"start_time_unix_us {flow.get('start_time_unix_us')!r} is not a positive integer"
    if "duration_us" in flow and not (_int(flow["duration_us"]) and flow["duration_us"] >= 0):
        return f"duration_us {flow['duration_us']!r} is negative or not an integer"
    if not (_int(flow.get("packet_count")) and flow["packet_count"] >= 1):
        return f"packet_count {flow.get('packet_count')!r} must be an integer >= 1"
    if not (_int(flow.get("byte_count")) and flow["byte_count"] >= 0):
        return f"byte_count {flow.get('byte_count')!r} must be an integer >= 0"
    return None


def reject_reason(raw):
    if not isinstance(raw, dict):
        return f"event is {type(raw).__name__}, expected a JSON object"
    if raw.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        return f"unsupported schema_version {raw.get('schema_version')!r}"
    flow = raw.get("flow")
    if not isinstance(flow, dict):
        return "missing 'flow' object"
    if "start_time_unix_us" not in flow:
        return "flow without start_time_unix_us"
    return flow_value_problem(flow)


def import_id_from_headers(headers):
    for key, value in headers or []:
        if key == IMPORT_HEADER and value:
            return value.decode("utf-8", "replace")
    return None


class StreamingDetector:
    def __init__(self, config, history_seconds=120, grace_seconds=1, input_name="kafka", scope="all",
                 partition_idle_seconds=2.0):
        if scope not in SCOPES:
            raise ValueError(f"scope must be one of {SCOPES}")
        self.history_us = int(history_seconds * US)
        self.grace_us = int(grace_seconds * US)
        self.input_name = input_name
        self.scope = scope
        self.src = {}
        self.dst = {}
        self.dirty_src = set()
        self.dirty_dst = set()
        self.max_event_us = None
        self.cutoff_us = None
        self.last_prune_us = None
        self.partitions = {}
        self.partition_idle = partition_idle_seconds
        self.emitted = {}  # key -> window end (for pruning)
        self.emitted_rules = []
        self.held = {}
        self.flows_total = 0
        self.too_late = 0
        self.config = None
        self.stat_cfg = None
        self._stat_key = None
        self.rolling = None
        self.set_config(config)

    def set_config(self, config):
        self.config = config
        rules_cfg = config.get("rules", {})
        src_sizes, dst_sizes = set(), set()
        stat = config.get("statistical", {})
        self.stat_cfg = None
        if self.scope in ("all", "source"):
            for name in enabled_rules(rules_cfg, SOURCE_RULES):
                src_sizes.add(rules_cfg[name]["window_seconds"])
            if stat.get("enabled"):
                self.stat_cfg = stat
                src_sizes.add(stat["window_seconds"])
        if self.scope in ("all", "destination"):
            for name in enabled_rules(rules_cfg, DESTINATION_RULES):
                dst_sizes.add(rules_cfg[name]["window_seconds"])
        self.src_sizes = sorted(src_sizes)
        self.dst_sizes = sorted(dst_sizes)

        stat_key = None
        if self.stat_cfg:
            stat_key = (stat["window_seconds"], stat["baseline_seconds"],
                        tuple(stat["features"]), stat["min_std"])
        if stat_key != self._stat_key:
            self._stat_key = stat_key
            self.rolling = RollingBaseline(self.stat_cfg) if self.stat_cfg else None
        elif self.rolling:
            self.rolling.cfg = self.stat_cfg

    @property
    def buffered(self):
        return len(self.src) + len(self.dst)

    def set_partitions(self, partitions, now=None):
        now = time.monotonic() if now is None else now
        self.partitions = {p: self.partitions.get(p, {"max": None, "seen": now}) for p in partitions}

    def watermark(self, now=None):
        if not self.partitions:
            return self.max_event_us
        now = time.monotonic() if now is None else now
        active = [e for e in self.partitions.values() if now - e["seen"] <= self.partition_idle]
        if not active:
            return self.max_event_us
        if any(e["max"] is None for e in active):
            return None
        return min(e["max"] for e in active)

    def add(self, flow, partition=None, now=None):
        self.flows_total += 1
        start = flow["start_time_unix_us"]
        end = start + (flow.get("duration_us") or 0)
        if self.max_event_us is None or end > self.max_event_us:
            self.max_event_us = end
        if partition is not None:
            now = time.monotonic() if now is None else now
            if self.partitions and all(now - e["seen"] > self.partition_idle for e in self.partitions.values()):
                for e in self.partitions.values():
                    e["max"] = None
                    e["seen"] = now
            entry = self.partitions.get(partition)
            if entry is None:
                entry = self.partitions[partition] = {"max": None, "seen": now}
            if entry["max"] is None or end > entry["max"]:
                entry["max"] = end
            entry["seen"] = now
        if self.max_event_us - start > self.history_us:
            self.too_late += 1
            return
        if not is_connection_attempt(flow):
            return

        src_ip = flow["source_ip"]
        for size in self.src_sizes:
            ws = window_start(start, size)
            key = (size, src_ip, ws)
            acc = self.src.get(key)
            if acc is None:
                acc = self.src[key] = new_source_acc()
            add_to_source(acc, flow)
            self.dirty_src.add(key)

        dst_ip = flow["destination_ip"]
        for size in self.dst_sizes:
            key = (size, dst_ip, window_start(start, size))
            acc = self.dst.get(key)
            if acc is None:
                acc = self.dst[key] = new_destination_acc()
            add_to_destination(acc, flow)
            self.dirty_dst.add(key)

    @staticmethod
    def _key(d):
        return (d["type"], d["source_ip"], d["destination_ip"],
                d["window_start_unix_us"], d["window_seconds"])

    def run(self, final=False, now=None, idle_us=0):
        """Evaluate the buffer. final=True also emits windows that are still open
        (used when the stream goes idle, e.g. at the end of a replay)."""
        if self.max_event_us is None:
            return []
        wm = self.watermark(now)
        self.cutoff_us = wm + idle_us - self.grace_us if wm is not None else float("-inf")
        rules_cfg = self.config.get("rules", {})
        stat_size = self.stat_cfg["window_seconds"] if self.stat_cfg else None

        rule_dets, stat_windows = [], []
        for key in [k for k in self.dirty_src if final or k[2] + k[0] * US <= self.cutoff_us]:
            self.dirty_src.discard(key)
            size, ip, start = key
            w = finalize_source(ip, start, size, self.src[key])
            rule_dets.extend(apply_rules(w, rules_cfg, SOURCE_RULES))
            if size == stat_size:
                stat_windows.append(w)
        for key in [k for k in self.dirty_dst if final or k[2] + k[0] * US <= self.cutoff_us]:
            self.dirty_dst.discard(key)
            size, ip, start = key
            w = finalize_destination(ip, start, size, self.dst[key])
            rule_dets.extend(apply_rules(w, rules_cfg, DESTINATION_RULES))

        rule_dets.sort(key=lambda d: d["window_start_unix_us"])
        stat_dets = self._score(stat_windows, final)
        new = self._select(rule_dets, stat_dets, final)

        records = build_output(new, self.input_name)
        for record, d in zip(records, new):
            record["detectionId"] = str(uuid.uuid5(
                DETECTION_NAMESPACE, "|".join(str(p) for p in self._key(d))))
        self._prune()
        return records

    def _score(self, windows, final):
        if not self.rolling or not windows:
            return []
        return score_windows(windows, self.rolling)

    def _rule_pending(self, stat_det):
        rules_cfg = self.config.get("rules", {})
        for size in self.src_sizes:
            if size <= stat_det["window_seconds"]:
                continue
            start = window_start(stat_det["window_start_unix_us"], size)
            if start + size * US <= self.cutoff_us:
                continue
            acc = self.src.get((size, stat_det["source_ip"], start))
            if acc and apply_rules(finalize_source(stat_det["source_ip"], start, size, acc),
                                   rules_cfg, SOURCE_RULES):
                return True
        return False

    def _select(self, rule_dets, stat_dets, final):
        stat_all = list(self.held.values()) + stat_dets
        self.held = {}
        stat_all = [s for s in stat_all if not any(same_activity(r, s) for r in self.emitted_rules)]

        new = []
        for d in combine(rule_dets, stat_all):
            key = self._key(d)
            if key in self.emitted:
                continue
            if d["methods"] == ["statistical"] and not final and self._rule_pending(d):
                self.held[key] = d
                continue
            window_end = d["window_start_unix_us"] + d["window_seconds"] * US
            self.emitted[key] = window_end
            if "rule" in d["methods"]:
                self.emitted_rules.append(d)
            new.append(d)
        return new

    def _prune(self):
        if self.last_prune_us is not None and self.max_event_us - self.last_prune_us < US:
            return
        self.last_prune_us = self.max_event_us
        keep_from = self.max_event_us - self.history_us
        for store, dirty in ((self.src, self.dirty_src), (self.dst, self.dirty_dst)):
            old = [k for k in store if k[2] + k[0] * US < keep_from]
            for k in old:
                del store[k]
                dirty.discard(k)
        if self.rolling:
            self.rolling.prune(keep_from)
        self.emitted = {k: end for k, end in self.emitted.items() if end >= keep_from}
        self.emitted_rules = [d for d in self.emitted_rules
                              if d["window_start_unix_us"] + d["window_seconds"] * US >= keep_from]
        self.held = {k: d for k, d in self.held.items()
                     if d["window_start_unix_us"] + d["window_seconds"] * US >= keep_from}