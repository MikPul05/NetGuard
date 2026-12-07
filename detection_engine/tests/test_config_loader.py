import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import config_loader
from conftest import ENGINE

CONFIG = ENGINE / "config.toml"


def test_bundled_config_is_valid(config):
    assert config_loader.validate(config) == []


@pytest.mark.parametrize("path,value", [
    (("rules", "port_scan", "window_seconds"), -10),
    (("rules", "port_scan", "window_seconds"), "10"),
    (("rules", "brute_force", "ports"), []),
    (("rules", "brute_force", "ports"), [22, 70000]),
    (("rules", "dos", "min_attempts_per_second"), -1),
    (("statistical", "z_threshold"), 0),
    (("statistical", "features"), ["nonsense"]),
    (("rules", "dos", "enabled"), "yes"),
])
def test_invalid_values_rejected(config, path, value):
    section = config
    for p in path[:-1]:
        section = section[p]
    section[path[-1]] = value
    assert config_loader.validate(config)


def test_not_an_object():
    assert config_loader.validate([1, 2]) == ["configuration is not an object"]


def test_deep_merge_keeps_missing_values():
    base = {"rules": {"dos": {"a": 1, "b": 2}}, "x": 1}
    merged = config_loader.deep_merge(base, {"rules": {"dos": {"b": 3}}})
    assert merged == {"rules": {"dos": {"a": 1, "b": 3}}, "x": 1}
    assert base["rules"]["dos"]["b"] == 2  # base not modified


@pytest.fixture
def backend():
    state = {"body": {}}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(state["body"]).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state, f"http://127.0.0.1:{server.server_port}/config/detection"
    server.shutdown()


def test_backend_config_overlays_file(backend):
    state, url = backend
    state["body"] = {"rules": {"port_scan": {"min_unique_dst_ports": 50}}}
    cfg, source, problem = config_loader.load(CONFIG, url)
    assert (source, problem) == ("backend", None)
    assert cfg["rules"]["port_scan"]["min_unique_dst_ports"] == 50
    assert cfg["rules"]["port_scan"]["window_seconds"] == 10  # from the file


def test_invalid_backend_config_falls_back_to_file(backend):
    state, url = backend
    state["body"] = {"rules": {"port_scan": {"window_seconds": -1}}}
    cfg, source, problem = config_loader.load(CONFIG, url)
    assert source == "file" and "rejected" in problem
    assert cfg["rules"]["port_scan"]["window_seconds"] == 10


def test_backend_down_falls_back_to_file():
    cfg, source, problem = config_loader.load(CONFIG, "http://127.0.0.1:1/config/detection", timeout=0.5)
    assert source == "file" and "unavailable" in problem