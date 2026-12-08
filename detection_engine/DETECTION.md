# NetGuard detection methods

The detection engine works on normalized flows (output of the importer). Only connection
attempts are analysed: TCP flows with a SYN sent by the initiator, UDP flows and ICMPv6 echo
requests (server replies such as SYN-ACK are ignored). The same code runs in batch mode
(`main.py`, `evaluate.py`) and in streaming mode (`streaming/streaming_detector.py`).

## Time windows (F05)

Tumbling event-time windows, `start = floor(t / size) * size`:

| Window | Key | Used by |
|---|---|---|
| 1 s | destination IP (sub-windows of the 10 s window) | DoS burst condition |
| 10 s | source IP | port scan, connection pattern, statistical method |
| 10 s | destination IP | DoS |
| 60 s | source IP | brute force (slow password guessing) |

Window sizes are configurable per rule (`config.toml` or dashboard Config page).

## Method 1: deterministic rules (F06)

| Type | Window | Condition (defaults) | Evidence |
|---|---|---|---|
| `PORT_SCAN` | 10 s / source | ≥ 20 unique destination ports | uniqueDstPorts, connectionAttempts |
| `BRUTE_FORCE` | 60 s / source | ≥ 10 attempts to the same `ip:port`, port in {21, 22, 23, 3389} | connectionAttempts, destinationPort |
| `SUSPICIOUS_CONNECTION_PATTERN` (abnormal connection pattern, host sweep) | 10 s / source | unanswered attempts (TCP SYN without ACK, ICMPv6 echo) to ≥ 20 different hosts on the same port | probedDstIps, destinationPort |
| `DOS_DDOS` | 10 s / destination | (≥ 100 attempts in the window **or** ≥ 50 in a single second) and ≤ 5 destination ports | connectionAttempts, peakAttemptsPerSecond, uniqueSrcIps |

`score = max(value / threshold)` over the rule's thresholds, so 1.0 means "exactly at the
threshold". Every detection carries the measured values (`evidence`) and the limits they were
compared with (`thresholds`).

The connection-pattern rule counts only *unanswered* attempts: a normal client completes the TCP
handshake (it sends ACK), so a busy web client that talks to many servers is not reported.

## Method 2: statistical z-score (F07)

1. **Features** per 10 s source window: `connection_attempts`, `unique_dst_ports`,
   `unique_dst_ips`, `byte_count`.
2. **Baseline (sliding)**: mean and standard deviation of each feature over the windows of
   the preceding 30 s (`baseline_seconds`), kept as running sums so it costs O(1) per window;
   `std = max(std, min_std = 1.0)` so that a constant feature does not produce infinite
   z-scores. "Normal" therefore follows the traffic:
   - the first 30 s of a stream (and the first 30 s after a pause longer than 30 s) are
     training only, so a new test or capture is not compared with old traffic;
   - windows flagged as anomalous are not added to the baseline, so an attack does not
     teach the detector that it is normal;
   - if more than a quarter of all hosts are anomalous in the same 10 s slot, the whole network
     changed level: the old baseline is dropped and the new level becomes normal; with 50+
     hosts in the slot this is not reported host by host.
3. **Score**: `z = (value − mean) / std` for every feature; the window is anomalous when any
   `z > 3.5` (one-sided: only increases are reported).
4. **Type** by the anomalous feature, in this order: unique ports/IPs →
   `SUSPICIOUS_CONNECTION_PATTERN`; connection attempts → `ABNORMAL_TRAFFIC`; bytes only →
   `UNKNOWN_ANOMALY`. `score = z / threshold`; evidence holds the feature values, the z-score,
   the deciding feature and the baseline mean/std.

### Why z-score

- **Explainable** (F09): every alert can be explained in one sentence – "this host made 62
  connection attempts in 10 s, normal is 3.1 ± 1.5, that is 39.7 standard deviations above
  normal". An operator can verify it by hand; ML models (isolation forest, autoencoder) cannot
  give that directly.
- **No labelled data needed**: it learns "normal" from the traffic itself, which suits a lab
  project without a large labelled dataset.
- **Cheap and streaming-friendly**: four counters per window and running sums for the baseline; O(1) per flow.
- **Complements the rules**: rules only find what they were written for; z-score finds any
  unusual increase, e.g. a flood from one host that is below the DoS threshold
  (`ABNORMAL_TRAFFIC`, 192.168.1.15 in the sample capture: no rule fires, z = 39.7).

### Why threshold 3.5

For a normal distribution z > 3 happens in 0.13 % of windows; with thousands of hosts this is
still many false alarms, and real counts have heavier tails. Measured:

| Data | z = 3.0 | z = 3.5 | z = 4.0 |
|---|---|---|---|
| Sample capture (labels.csv): statistical precision / recall | 0.946 / 1.000 | 1.000 / 1.000 | 1.000 / 1.000 |
| Perf-test traffic (2000 hosts, 5000 flows/s, 120 s): statistical false alarms | 99 | 25 | 12 |

3.5 is the lowest threshold that removes all false alarms on the labelled capture and cuts them by
75 % on the load-test traffic, while every labelled and injected attack is still detected. 4.0
reduces false alarms further but makes the method blind to smaller real increases, so 3.5 was
chosen. The threshold can be changed on the dashboard Config page.

## Combining the methods

A statistical detection that overlaps a rule detection in time and refers to the same activity
(same source IP, or the DoS target is among its destinations) is merged into the rule detection:
`detectionMethods = ["rule", "statistical"]` and the z-score details are added as
`statisticalEvidence`. Remaining statistical detections are reported on their own.

| | Rules | z-score |
|---|---|---|
| Finds | known patterns (scan, brute force, sweep, DoS) | any unusual increase in volume or spread |
| Needs | hand-set thresholds per attack | 30 s of normal traffic, one threshold |
| Explanation | "value ≥ limit" | "value vs normal mean ± std" |
| Weak points | misses unknown/low-and-slow attacks, thresholds depend on the network | false alarms on heavy-tailed traffic, an attack in the first 30 s becomes part of the baseline, global baseline for all hosts |

## Streaming mode and performance (NFR01, NFR02)

In the platform the engine runs in `streaming/streaming_detector.py` (Kafka topic `flows` →
topic `detections`). Every flow is processed once: it updates the accumulators of its windows
(O(1) per flow). A window is evaluated when it closes in event time – window end + 1 s grace,
where "time" is the minimum over all Kafka partitions, so a partition that is read later cannot
be cut off. Windows are kept for 120 s, so late flows are still counted (re-evaluation, no
duplicate alerts thanks to deterministic detection IDs). When traffic stops, event time is
advanced by the idle time so the last windows close on time as well.

`tests/perf.py` (5000 flows/s for 300 s, 2000 normal hosts, 14 injected attacks):

| | First version (re-evaluated a 180 s buffer every 2 s) | Incremental version |
|---|---|---|
| Throughput | 212 flows/s – FAIL | 4,989 flows/s – PASS |
| p95 latency (window end → detection) | 203,384 ms – FAIL | 1,571 ms – PASS |
| Injected attacks detected | port scan, brute force, DoS missing – FAIL | all – PASS |
| Detector CPU / memory | 107 % / 399 MB | 12 % / 508 MB |

On the same run the statistical method raised about 70 alerts for normal hosts (≈ 0.1 % of
~60,000 host windows) – the expected false-alarm level of a z-score test with many hosts.

## Detection quality (sample capture, `evaluate.py`)

Unit = (source host, 10 s window); a unit is an attack if it overlaps a labelled attack of that
host, flagged if a detection overlaps it.

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| rule | 34 | 6 | 1 | 109 | 0.850 | 0.971 | 0.907 | 0.052 |
| statistical | 35 | 0 | 0 | 115 | 1.000 | 1.000 | 1.000 | 0.000 |
| combined | 35 | 6 | 0 | 109 | 0.854 | 1.000 | 0.921 | 0.052 |

The rule false positives come from the DoS detection: its source is "multiple", so every host
that talked to the attacked server during the attack window is counted as flagged – a property
of the evaluation unit, not of the rule. The rule false negative is `ABNORMAL_TRAFFIC`, for
which there is no rule by design.

## Sliding baseline – why it was needed

The first streaming version learned the baseline once, from the first 30 s after the detector
started. In a perf run that came after a quiet capture the baseline was "a few connections per
host", so every host of the load test looked anomalous: 61,911 false
`SUSPICIOUS_CONNECTION_PATTERN` alerts and p95 latency 3.15 s (NFR02 FAIL). Measured offline
with the same traffic profile:

| Scenario | Frozen baseline | Sliding baseline |
|---|---|---|
| Sample capture, then load-test traffic (5000 flows/s, 120 s) | 24,000 false alerts | 31 |
| 2500 flows/s for 60 s, then 5000 flows/s for 90 s without a pause | 9,953 | 34 |
| Sample capture (labels.csv): statistical precision / recall | 1.000 / 1.000 | 1.000 / 1.000 |

## Known limitations

- Fixed (tumbling) windows: an attack split by a window boundary may stay below a threshold in
  both windows.
- One global baseline for all hosts; servers that are always busy look anomalous, quiet hosts
  can grow a lot before they are noticed. Per-host baselines would fix this.
- A network-wide change that involves over a quarter of hosts (e.g. a huge DDoS) is treated as a
  new traffic level by the z-score method; the DoS rule still reports it.
- A robust variant (median and MAD, log of byte counts) would reduce false alarms on
  heavy-tailed features.