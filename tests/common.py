import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "tests" / "reports"
DATA = ROOT / "data"
SAMPLE_PCAP = ROOT / "detection_engine" / "sample_data" / "test_attacks.pcap"
LABELS = ROOT / "detection_engine" / "sample_data" / "labels.csv"
API = "http://localhost:5000"
FRONTEND = "http://localhost:5173"
KAFKA_BIN = "/opt/kafka/bin"


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def compose(*args, check=True, timeout=600, input_text=None):
    res = subprocess.run(
        ["docker", "compose", *args], cwd=ROOT, capture_output=True, text=True,
        timeout=timeout, input=input_text,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"docker compose {' '.join(args)} failed:\n{res.stdout}\n{res.stderr}")
    return res


def compose_bg(*args, stdout=None):
    return subprocess.Popen(
        ["docker", "compose", *args], cwd=ROOT, stdout=stdout or subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
    )


def tool(*args, name=None):
    named = ("--name", name) if name else ()
    return ("run", "--rm", "-T", "--no-deps", *named, "-v", f"{ROOT / 'tests'}:/tests",
            "--entrypoint", "python", "netguard", *args)


def require_env():
    if not (ROOT / ".env").exists():
        sys.exit("Missing .env - run: cp .env.example .env")


def stack_up(fresh=False):
    require_env()
    if fresh:
        log("Resetting stack (docker compose down -v)")
        compose("down", "-v", "--remove-orphans")
    log("Starting stack (docker compose up -d --build --wait)")
    compose("up", "-d", "--build", "--wait", timeout=1200)


def psql(sql):
    res = compose("exec", "-T", "db", "sh", "-c",
                  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA -F "|" -c "$1"', "_", sql)
    return [line.split("|") for line in res.stdout.strip().splitlines() if line]


def scalar(sql):
    rows = psql(sql)
    return rows[0][0] if rows else None


def http_get(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            body = r.read().decode()
            status = r.status
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e)
    try:
        return status, json.loads(body)
    except json.JSONDecodeError:
        return status, body


def api(path, timeout=10):
    return http_get(API + path, timeout)


def http(method, url, body=None, headers=None, timeout=10, raw_body=None):
    data = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, text, rh = r.status, r.read().decode(errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        status, text, rh = e.code, e.read().decode(errors="replace"), dict(e.headers)
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e), {}
    try:
        return status, json.loads(text), rh
    except json.JSONDecodeError:
        return status, text, rh


def wait_until(fn, timeout, interval=2.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    return last


def ensure_pcap():
    DATA.mkdir(exist_ok=True)
    target = DATA / SAMPLE_PCAP.name
    if not target.exists():
        shutil.copy(SAMPLE_PCAP, target)
    return target.name


def stream_pcap(name):
    res = compose("run", "--rm", "-T", "netguard", "stream", name)
    out = res.stdout + res.stderr
    published = 0
    for line in out.splitlines():
        if line.startswith("Published "):
            published = int(line.split()[1])
    return published, out


def publish_file(rel_path):
    res = compose("run", "--rm", "-T", "netguard", "publish", rel_path)
    for line in (res.stdout + res.stderr).splitlines():
        if line.startswith("Published "):
            return int(line.split()[1])
    return 0


def topic_end_offsets(topic):
    res = compose("exec", "-T", "kafka", f"{KAFKA_BIN}/kafka-get-offsets.sh",
                  "--bootstrap-server", "localhost:9092", "--topic", topic, check=False)
    total = 0
    for line in res.stdout.strip().splitlines():
        parts = line.split(":")
        if len(parts) == 3 and parts[2].isdigit():
            total += int(parts[2])
    return total


def group_lag(group, topic=None):
    res = compose("exec", "-T", "kafka", f"{KAFKA_BIN}/kafka-consumer-groups.sh",
                  "--bootstrap-server", "localhost:9092", "--describe", "--group", group,
                  check=False, timeout=60)
    lag = 0
    found = False
    for line in res.stdout.splitlines():
        cols = line.split()
        if len(cols) >= 6 and cols[0] == group and (topic is None or cols[1] == topic):
            found = True
            if cols[5].isdigit():
                lag += int(cols[5])
    return lag if found else None


def group_assignment(group, topic="flows"):
    res = compose("exec", "-T", "kafka", f"{KAFKA_BIN}/kafka-consumer-groups.sh",
                  "--bootstrap-server", "localhost:9092", "--describe", "--group", group,
                  check=False, timeout=60)
    members = {}
    for line in res.stdout.splitlines():
        cols = line.split()
        if len(cols) >= 7 and cols[0] == group and cols[1] == topic and cols[6] != "-":
            members[cols[6]] = members.get(cols[6], 0) + 1
    return members


def skip_persist_backlog(group="netguard-persistence-group", threshold=10000):
    lag = group_lag(group, "flows")
    if lag is None or lag < threshold:
        return 0
    log(f"Skipping {lag} unpersisted flows left by an earlier test (offsets -> latest)")
    compose("stop", "consumer", timeout=120)
    wait_until(lambda: "Empty" in compose(
        "exec", "-T", "kafka", f"{KAFKA_BIN}/kafka-consumer-groups.sh", "--bootstrap-server",
        "localhost:9092", "--describe", "--group", group, "--state", check=False).stdout, 90, 3)
    compose("exec", "-T", "kafka", f"{KAFKA_BIN}/kafka-consumer-groups.sh", "--bootstrap-server",
            "localhost:9092", "--group", group, "--reset-offsets", "--to-latest", "--topic", "flows",
            "--execute", check=False)
    compose("up", "-d", "--wait", "consumer", timeout=300)
    return lag


def service_containers(service):
    res = compose("ps", "-q", service, check=False)
    return [c for c in res.stdout.split() if c]


def logs_since(service, since):
    res = compose("logs", "--no-color", "--since", since, service, check=False)
    return res.stdout + res.stderr


def iso_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_commit():
    res = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                         capture_output=True, text=True)
    dirty = subprocess.run(["git", "status", "--porcelain", "--", ".", ":(exclude)tests/reports"], cwd=ROOT,
                           capture_output=True, text=True).stdout.strip()
    return res.stdout.strip() + (" (uncommitted changes)" if dirty else "")


def environment():
    info = {}
    res = subprocess.run(["docker", "info", "--format", "{{json .}}"], capture_output=True, text=True)
    try:
        d = json.loads(res.stdout)
        info["Docker"] = f"{d.get('ServerVersion')} on {d.get('OperatingSystem')}, kernel {d.get('KernelVersion')}"
        info["Docker resources"] = f"{d.get('NCPU')} CPUs, {int(d.get('MemTotal', 0)) / 1024 ** 3:.1f} GB RAM"
    except (json.JSONDecodeError, TypeError, ValueError):
        info["Docker"] = "unknown"
    try:
        model = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
        info["Host CPU"] = model
    except (OSError, StopIteration):
        pass
    try:
        mem_kb = next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemTotal"))
        info["Host RAM"] = f"{mem_kb / 1024 ** 2:.1f} GB"
    except (OSError, StopIteration, ValueError):
        pass
    info["Python"] = sys.version.split()[0]
    return info


class Report:
    def __init__(self, name, title):
        self.name = name
        self.title = title
        self.rows = []
        self.notes = []
        self.started = datetime.now()

    def add(self, test_id, test, conditions, expected, actual, passed, comment=""):
        status = "PASS" if passed else "FAIL"
        if passed is None:
            status = "INFO"
        self.rows.append((test_id, test, conditions, expected, str(actual), status, comment))
        log(f"{status:4s} {test_id} {test}: {actual}")
        return passed

    def note(self, text):
        self.notes.append(text)

    def write(self):
        REPORTS.mkdir(parents=True, exist_ok=True)
        stamp = self.started.strftime("%Y%m%d-%H%M%S")
        path = REPORTS / f"{self.name}-{stamp}.md"
        esc = lambda v: str(v).replace("|", "\\|").replace("\n", " ")
        failed = sum(1 for r in self.rows if r[5] == "FAIL")
        passed = sum(1 for r in self.rows if r[5] == "PASS")
        lines = [
            f"# {self.title}",
            "",
            f"- Date: {self.started.strftime('%Y-%m-%d %H:%M:%S')}",
            f"- Commit: {git_commit()}",
            f"- Result: {passed} PASS, {failed} FAIL",
        ]
        lines += [f"- {k}: {v}" for k, v in environment().items()]
        lines += [
            "",
            "| ID | Test case | Conditions | Expected result | Actual result | Status | Comments |",
            "|---|---|---|---|---|---|---|",
        ]
        lines += ["| " + " | ".join(esc(v) for v in row) + " |" for row in self.rows]
        if self.notes:
            lines += ["", "## Notes", ""] + [f"- {n}" for n in self.notes]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        log(f"Report: {path.relative_to(ROOT)}  ({passed} PASS, {failed} FAIL)")
        return failed == 0
