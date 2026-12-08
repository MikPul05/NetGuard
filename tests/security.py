import argparse
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from common import API, ROOT, Report, compose, http, log, psql, stack_up

CONFIG_FILE = ROOT / "backend" / "config.toml"
# Only the Configuration page needs the admin login; the monitoring endpoints are public by design.
PROTECTED_GET = ["/config/detection", "/sources/"]
LEAK_MARKERS = ["Traceback", "psycopg2", "File \"/app", "SELECT ", "Werkzeug Debugger"]


def read_env(key):
    """Value of KEY from the .env file in the repository root, or None."""
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    return None


def bearer(token):
    return {"Authorization": f"Bearer {token}"} if token else {}


def login(user, password):
    status, body, _ = http("POST", API + "/auth/login", {"username": user, "password": password})
    token = body.get("token") if isinstance(body, dict) else None
    return status, token


def leaks(body):
    text = str(body)
    return [m for m in LEAK_MARKERS if m in text]


def test_authentication(report, creds):
    no_auth = []
    for path in PROTECTED_GET:
        status, _, _ = http("GET", API + path)
        if status not in (401, 403):
            no_auth.append(f"{path}={status}")
    report.add("SEC-01", "Admin endpoints require authentication (NFR06)", "GET without Authorization header",
               "401 on every admin endpoint",
               "all rejected" if not no_auth else f"{len(no_auth)}/{len(PROTECTED_GET)} open: {', '.join(no_auth)}",
               not no_auth)

    accepted = []
    for path in PROTECTED_GET:
        status, _, _ = http("GET", API + path, headers=bearer("forged-token-123"))
        if status not in (401, 403):
            accepted.append(path)
    report.add("SEC-02", "Invalid token rejected (NFR06)", "Authorization: Bearer forged-token-123",
               "401", "all rejected" if not accepted else f"accepted on {len(accepted)} endpoints",
               not accepted)

    status, token = login(creds["admin_user"], "definitely-wrong-password")
    report.add("SEC-03", "Login with wrong password", "POST /auth/login", "401, no token",
               f"{status}, token={'yes' if token else 'no'}", status == 401 and not token)

    status, token = login(creds["admin_user"], creds["admin_password"])
    report.add("SEC-04", "Login with valid credentials", "POST /auth/login (admin)", "200 + token",
               f"{status}, token={'yes' if token else 'no'}", status == 200 and bool(token))

    status, me, _ = http("GET", API + "/auth/me")
    anon_user = me.get("username") if isinstance(me, dict) else None
    report.add("SEC-05", "Identity requires a token", "GET /auth/me without token", "401",
               f"{status}" + (f", returned user '{anon_user}'" if anon_user else ""), status == 401)


def test_authorization(report, creds):
    _, admin_token = login(creds["admin_user"], creds["admin_password"])
    backup = CONFIG_FILE.with_suffix(".toml.sectest-backup")
    had_file = CONFIG_FILE.exists()
    if had_file:
        shutil.copy(CONFIG_FILE, backup)
    try:
        _, current, _ = http("GET", API + "/config/detection", headers=bearer(admin_token))
        payload = current if isinstance(current, dict) else {}

        status, _, _ = http("PUT", API + "/config/detection", payload)
        report.add("SEC-06", "Admin operation without login (NFR06, sec. 12)",
                   "PUT /config/detection without token", "401", status, status in (401, 403))

        status, _, _ = http("PUT", API + "/config/detection", payload, headers=bearer("forged-token-123"))
        report.add("SEC-07", "Admin operation with a forged token (NFR06, sec. 12)",
                   "PUT /config/detection with Authorization: Bearer forged-token-123", "401",
                   status, status in (401, 403))

        before = int(psql("SELECT COUNT(*) FROM audit_logs")[0][0])
        status, _, _ = http("PUT", API + "/config/detection", payload, headers=bearer(admin_token))
        report.add("SEC-08", "Admin operation as admin", "PUT /config/detection with admin token (same config)",
                   "200", status, status == 200)
        rows = psql(f"SELECT username, action FROM audit_logs ORDER BY id DESC LIMIT 1")
        after = int(psql("SELECT COUNT(*) FROM audit_logs")[0][0])
        user = rows[0][0] if rows else None
        report.add("SEC-09", "Administrative event logged (sec. 12)", "after admin config change",
                   "audit_logs row with the admin username",
                   f"{after - before} new row(s), username={user}",
                   after > before and user == creds["admin_user"])

        service = read_env("DETECTOR_API_TOKEN")
        get_status, _, _ = http("GET", API + "/config/detection", headers=bearer(service))
        put_status, _, _ = http("PUT", API + "/config/detection", payload, headers=bearer(service))
        src_status, _, _ = http("GET", API + "/sources/", headers=bearer(service))
        report.add("SEC-22", "Detector service token is read-only (NFR06, sec. 12)",
                   "DETECTOR_API_TOKEN from .env on GET/PUT /config/detection and GET /sources/",
                   "GET config 200, PUT 401, other admin endpoints 401",
                   f"GET {get_status}, PUT {put_status}, /sources/ {src_status}",
                   bool(service) and get_status == 200 and put_status in (401, 403) and src_status in (401, 403))

        bad_cfgs = {
            "not an object": b'"hello"',
            "negative window": None,
            "malformed JSON": b"{rules: ",
        }
        neg = dict(payload)
        neg["rules"] = dict(payload.get("rules", {}))
        neg["rules"]["port_scan"] = dict(neg["rules"].get("port_scan", {}), window_seconds=-5)
        results = []
        for name, raw in bad_cfgs.items():
            if raw is None:
                status, body, _ = http("PUT", API + "/config/detection", neg, headers=bearer(admin_token))
            else:
                status, body, _ = http("PUT", API + "/config/detection", raw_body=raw, headers=bearer(admin_token))
            results.append((name, status))
        bad = [f"{n}={s}" for n, s in results if s != 400]
        report.add("SEC-10", "Config input validated (NFR06)", "PUT /config/detection with invalid bodies",
                   "400 for each", "all rejected" if not bad else ", ".join(bad), not bad)
    finally:
        if had_file:
            shutil.copy(backup, CONFIG_FILE)
            backup.unlink()
        elif CONFIG_FILE.exists():
            CONFIG_FILE.unlink()


def test_input_validation(report, token):
    cases = [
        "/alerts?page=abc", "/alerts?size=-5", "/alerts?from=not-a-date", "/alerts?size=99999999999999999999",
        "/flows?size=x", "/flows?protocol=tcp", "/traffic/top-talkers?limit=abc", "/stats/summary?from=x&to=y",
    ]
    server_errors = []
    leaked = []
    for path in cases:
        status, body, _ = http("GET", API + path, headers=bearer(token))
        if status >= 500 or status == 0:
            server_errors.append(f"{path}={status}")
        if leaks(body):
            leaked.append(path)
    report.add("SEC-11", "Invalid query parameters (NFR06)", f"{len(cases)} malformed requests",
               "400, never 5xx", "all 4xx" if not server_errors else f"{len(server_errors)} x 5xx: {', '.join(server_errors)}",
               not server_errors)
    report.add("SEC-12", "No internal details in errors", "bodies of the malformed requests",
               "no stack traces / SQL / driver names", "clean" if not leaked else f"leaks on {', '.join(leaked)}",
               not leaked)

    injections = [
        ("/alerts?sourceIp=' OR '1'='1", lambda s, b: s in (200, 400) and (s == 400 or b.get("total", 0) == 0)),
        ("/alerts?sort=timestamp;DROP TABLE alerts", lambda s, b: s in (200, 400)),
        ("/flows?src=1' OR '1'='1", lambda s, b: s in (200, 400) and (s == 400 or b.get("total", 0) == 0)),
        ("/detections/' OR '1'='1", lambda s, b: s in (400, 404)),
    ]
    failed = []
    for path, ok in injections:
        status, body, _ = http("GET", API + path.replace(" ", "%20").replace("'", "%27"), headers=bearer(token))
        if not ok(status, body if isinstance(body, dict) else {}):
            failed.append(f"{path}={status}")
    tables = {r[0] for r in psql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
    intact = {"alerts", "detections", "flows"} <= tables
    report.add("SEC-13", "SQL injection", "classic payloads in filters, sort and path",
               "no extra rows returned, tables intact, no 5xx",
               ("ok" if not failed else "; ".join(failed)) + f", tables intact={intact}",
               not failed and intact)


def test_abuse(report, creds, burst):
    def hit(_):
        status, _, _ = http("GET", API + "/alerts", timeout=30)   # public endpoint
        return status

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=20) as pool:
        statuses = list(pool.map(hit, range(burst)))
    secs = time.monotonic() - t0
    limited = statuses.count(429)
    errors = sum(1 for s in statuses if s >= 500 or s == 0)
    report.add("SEC-14", "API rate limiting (NFR06)", f"{burst} requests in {secs:.1f}s from one client",
               "some requests answered 429", f"{limited} x 429, {errors} x 5xx/conn errors",
               limited > 0, "basic API-abuse protection")

    statuses = [login(creds["admin_user"], f"wrong-{i}")[0] for i in range(30)]
    blocked = sum(1 for s in statuses if s == 429)
    report.add("SEC-15", "Login brute-force protection (NFR06)", "30 wrong passwords for admin",
               "lockout / 429 after a few attempts", f"{blocked} x 429, last status {statuses[-1]}",
               blocked > 0)

    big = {"padding": "x" * (5 * 1024 * 1024)}
    status, _, _ = http("PUT", API + "/config/detection", big, headers=bearer(creds.get("token")), timeout=30)
    report.add("SEC-16", "Oversized request body", "5 MB JSON to PUT /config/detection (admin token)",
               "413", status, status == 413,
               "" if creds.get("token") else "no admin token - login unavailable")

    status, _, headers = http("GET", API + "/health", headers={"Origin": "http://evil.example"})
    allow = headers.get("Access-Control-Allow-Origin")
    report.add("SEC-17", "CORS restricted to the dashboard", "request with Origin: http://evil.example",
               "no Access-Control-Allow-Origin for foreign origins", f"Access-Control-Allow-Origin: {allow}",
               allow not in ("*", "http://evil.example"))


def test_secrets(report):
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    ignored_env = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT).returncode == 0
    env_tracked = ".env" in tracked
    report.add("SEC-18", ".env not committed (sec. 12)", "git check-ignore .env / git ls-files",
               ".env ignored and not tracked", f"ignored={ignored_env}, tracked={env_tracked}",
               ignored_env and not env_tracked)

    hits = []
    for key in ("POSTGRES_PASSWORD", "ADMIN_PASSWORD", "SECRET_KEY"):
        value = read_env(key)
        if value and not value.startswith("change-me"):
            res = subprocess.run(["git", "grep", "-l", "-F", value],
                                 cwd=ROOT, capture_output=True, text=True)
            hits += [f"{key} in {f}" for f in res.stdout.split()]
    report.add("SEC-19", "Secrets not in tracked files (sec. 12)",
               "git grep for the POSTGRES_PASSWORD, ADMIN_PASSWORD and SECRET_KEY values from .env", "not found",
               "not found" if not hits else f"found: {', '.join(hits)}", not hits,
               "" if not hits else "rotate the secret or remove the hard-coded defaults")


def test_dependencies(report):
    res = compose("run", "--rm", "--no-deps", "-T", "--entrypoint", "sh", "seed", "-c",
                  "pip install -q pip-audit >/dev/null 2>&1 && pip-audit -r requirements.txt 2>&1 | tail -n 15",
                  check=False, timeout=600)
    out = res.stdout.strip()
    clean = "No known vulnerabilities" in out
    summary = next((l for l in reversed(out.splitlines()) if "vulnerabilit" in l.lower()),
                   out.splitlines()[-1] if out else "no output")
    report.add("SEC-20", "Backend dependency vulnerabilities", "pip-audit -r backend/requirements.txt",
               "no known vulnerabilities", summary, clean)

    res = compose("exec", "-T", "frontend", "npm", "audit", "--omit=dev", check=False, timeout=300)
    out = res.stdout.strip()
    summary = next((l for l in reversed(out.splitlines()) if "vulnerabilit" in l.lower()),
                   out.splitlines()[-1] if out else "no output")
    report.add("SEC-21", "Frontend dependency vulnerabilities", "npm audit --omit=dev",
               "found 0 vulnerabilities", summary, "found 0 vulnerabilities" in out)


def main():
    parser = argparse.ArgumentParser(description="NetGuard security tests (NFR06, sec. 12)")
    parser.add_argument("--burst", type=int, default=300, help="requests in the rate-limit test")
    parser.add_argument("--skip-audit", action="store_true", help="skip dependency scans (need internet)")
    args = parser.parse_args()
    creds = {
        "admin_user": os.environ.get("NETGUARD_ADMIN_USER", "admin"),
        "admin_password": os.environ.get("NETGUARD_ADMIN_PASSWORD") or read_env("ADMIN_PASSWORD") or "",
    }

    report = Report("security", "NetGuard - Security tests")
    stack_up()
    steps = [
        ("authentication", lambda: test_authentication(report, creds)),
        ("authorization", lambda: test_authorization(report, creds)),
        ("input validation", lambda: test_input_validation(report, login(creds["admin_user"], creds["admin_password"])[1])),
        ("abuse", lambda: test_abuse(report, creds, args.burst)),
        ("secrets", lambda: test_secrets(report)),
    ]
    if not args.skip_audit:
        steps.append(("dependencies", lambda: test_dependencies(report)))
    creds["token"] = login(creds["admin_user"], creds["admin_password"])[1]
    for name, step in steps:
        try:
            step()
        except Exception as e:
            report.add("SEC-ERR", name, "-", "completes", f"aborted: {e}", False)
    report.note("Single admin account (Configuration page only). Credentials: NETGUARD_ADMIN_USER/PASSWORD, "
                "defaults: user 'admin' and ADMIN_PASSWORD from .env.")
    report.note("The authorization test restores backend/config.toml after it runs.")
    ok = report.write()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
