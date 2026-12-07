import json
import os
import pathlib
import urllib.error
import urllib.request

API = "http://localhost:5000"

public_endpoints = [
    "/health",
    "/alerts",
    "/alerts/latest",
    "/alerts/1",
    "/detections/d-00001",
    "/detections/d-00001/evidence",
    "/detections/d-00001/trace",
    "/traffic/current",
    "/traffic/timeseries",
    "/traffic/top-talkers",
    "/flows",
    "/stats/summary",
    "/stats/methods",
    "/stats/quality",
    "/runs",
]

# need the admin login (Configuration page)
admin_endpoints = [
    "/config/detection",
    "/sources/",
]


def admin_password():
    """ADMIN_PASSWORD from the environment or from the .env file in the repository root."""
    if os.environ.get("ADMIN_PASSWORD"):
        return os.environ["ADMIN_PASSWORD"]
    env = pathlib.Path(__file__).resolve().parents[2] / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    return ""


def get(path, token=None):
    req = urllib.request.Request(API + path, headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        return urllib.request.urlopen(req).status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError as e:
        return str(e)


def login():
    body = json.dumps({"username": "admin", "password": admin_password()}).encode()
    req = urllib.request.Request(API + "/auth/login", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req))["token"]
    except (OSError, KeyError, ValueError):
        return None


def report(ok, label, result):
    print(f"[{'OK' if ok else 'FAIL'}]{' ' if ok else ''}  {label:44} -> {result}")


for ep in public_endpoints:
    status = get(ep)
    report(status == 200, ep, status)

for ep in admin_endpoints:
    status = get(ep)
    report(status == 401, f"{ep} without login (expect 401)", status)

token = login()
report(token is not None, "/auth/login as admin", "token received" if token else "login failed - check ADMIN_PASSWORD")
if token:
    for ep in admin_endpoints:
        status = get(ep, token)
        report(status == 200, f"{ep} as admin", status)
