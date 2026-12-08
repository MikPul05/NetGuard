import statistics

from windows import build_source_windows
from rules import raw_detection

FEATURE_NAMES = {
    "connection_attempts": "connectionAttempts",
    "unique_dst_ports": "uniqueDstPorts",
    "unique_dst_ips": "uniqueDstIps",
    "byte_count": "byteCount",
}


def training_cutoff(windows, cfg):
    """Windows starting before this time (first window + baseline_seconds) form the baseline."""
    first = min(w["window_start_unix_us"] for w in windows)
    return first + cfg["baseline_seconds"] * 1_000_000


def build_baseline(windows, cfg):
    if not windows:
        return {}
    cutoff = training_cutoff(windows, cfg)
    training = [w for w in windows if w["window_start_unix_us"] < cutoff]
    if len(training) < 2:
        training = windows

    baseline = {}
    for feature in cfg["features"]:
        values = [w[feature] for w in training]
        baseline[feature] = {
            "mean": statistics.mean(values),
            "std": max(statistics.pstdev(values), cfg["min_std"]),
        }
    return baseline


TYPE_BY_FEATURES = [
    ("SUSPICIOUS_CONNECTION_PATTERN", ["unique_dst_ports", "unique_dst_ips"]),
    ("ABNORMAL_TRAFFIC", ["connection_attempts"]),
    ("UNKNOWN_ANOMALY", ["byte_count"]),
]


def classify(z_scores, anomalous_features):
    for det_type, features in TYPE_BY_FEATURES:
        hits = [f for f in features if f in anomalous_features]
        if hits:
            return det_type, max(hits, key=lambda f: z_scores[f])
    return "UNKNOWN_ANOMALY", max(anomalous_features, key=lambda f: z_scores[f])


def score_window(w, baseline, cfg):
    """z-score of one source window against the baseline; detection or None."""
    z_scores = {
        f: (w[f] - baseline[f]["mean"]) / baseline[f]["std"] for f in cfg["features"]
    }
    anomalous = [f for f, z in z_scores.items() if z > cfg["z_threshold"]]
    if not anomalous:
        return None
    det_type, top = classify(z_scores, anomalous)
    destination = w["dst_ips"][0] if w["unique_dst_ips"] == 1 else "multiple"
    evidence = {FEATURE_NAMES[f]: w[f] for f in cfg["features"]}
    evidence.update({
        "zScore": round(z_scores[top], 2),
        "zScoreFeature": FEATURE_NAMES[top],
        "baselineMean": round(baseline[top]["mean"], 2),
        "baselineStd": round(baseline[top]["std"], 2),
    })
    return raw_detection(
        det_type, "statistical", w["source_ip"], destination, w["dst_ips"], w,
        evidence=evidence, thresholds={"zScore": cfg["z_threshold"]},
    )


class RollingBaseline:
    LEVEL_SHIFT_MIN_GROUP = 10
    LEVEL_SHIFT_MIN_HOSTS = 50

    def __init__(self, cfg):
        self.cfg = cfg
        self.buckets = {}
        self.contrib = {}
        self.epoch = None

    def _span(self):
        return self.cfg["baseline_seconds"] * 1_000_000

    def baseline_for(self, start):
        lo = start - self._span()
        feats = self.cfg["features"]
        n, s, q = 0, [0.0] * len(feats), [0.0] * len(feats)
        for b_start, b in self.buckets.items():
            if lo <= b_start < start:
                n += b["n"]
                for i in range(len(feats)):
                    s[i] += b["s"][i]
                    q[i] += b["q"][i]
        if n < 2:
            return None
        baseline = {}
        for i, f in enumerate(feats):
            mean = s[i] / n
            var = max(q[i] / n - mean * mean, 0.0)
            baseline[f] = {"mean": mean, "std": max(var ** 0.5, self.cfg["min_std"])}
        return baseline

    def _add(self, w):
        key = (w["source_ip"], w["window_start_unix_us"])
        old = self.contrib.pop(key, None)
        b = self.buckets.setdefault(w["window_start_unix_us"],
                                    {"n": 0, "s": [0.0] * len(self.cfg["features"]),
                                     "q": [0.0] * len(self.cfg["features"])})
        if old is not None:
            b["n"] -= 1
            for i, v in enumerate(old):
                b["s"][i] -= v
                b["q"][i] -= v * v
        vals = tuple(w[f] for f in self.cfg["features"])
        b["n"] += 1
        for i, v in enumerate(vals):
            b["s"][i] += v
            b["q"][i] += v * v
        self.contrib[key] = vals

    def score_group(self, windows):
        start = windows[0]["window_start_unix_us"]
        lo = start - self._span()
        if self.epoch is None or not any(lo <= b < start for b in self.buckets):
            self.epoch = start
        dets, flagged = [], set()
        baseline = self.baseline_for(start) if start >= self.epoch + self._span() else None
        if baseline:
            for w in windows:
                d = score_window(w, baseline, self.cfg)
                if d:
                    dets.append(d)
                    flagged.add(w["source_ip"])
        if len(flagged) * 4 > len(windows) and len(windows) >= self.LEVEL_SHIFT_MIN_GROUP:
            self.prune(start)
            learn = windows
            if len(windows) >= self.LEVEL_SHIFT_MIN_HOSTS:
                dets = []
        else:
            learn = [w for w in windows if w["source_ip"] not in flagged]
        for w in learn:
            self._add(w)
        return dets

    def prune(self, before_us):
        for b_start in [b for b in self.buckets if b < before_us]:
            del self.buckets[b_start]
        for key in [k for k in self.contrib if k[1] < before_us]:
            del self.contrib[key]


def score_windows(windows, rolling):
    groups = {}
    for w in windows:
        groups.setdefault(w["window_start_unix_us"], []).append(w)
    dets = []
    for start in sorted(groups):
        dets.extend(rolling.score_group(sorted(groups[start], key=lambda w: w["source_ip"])))
    return dets


def run_statistical(flows, config):
    cfg = config["statistical"]
    if not cfg["enabled"]:
        return []
    windows = build_source_windows(flows, cfg["window_seconds"])
    return score_windows(windows, RollingBaseline(cfg))