import copy
import sys
from pathlib import Path

import pytest

ENGINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ENGINE))

import config_loader  # noqa: E402

T0 = 1_760_000_040_000_000  # aligned to 10 s and 60 s windows
SEC = 1_000_000
SAMPLE_FLOWS = ENGINE / "sample_data" / "flows_example.jsonl"
SAMPLE_LABELS = ENGINE / "sample_data" / "labels.csv"


def make_flow(src="10.0.0.1", dst="10.0.0.2", dport=80, t=0.0, proto=6, packets=3,
              syn=1, ack=None, size=120, sport=40000):
    """A normalized flow; t = seconds after T0. Default: completed TCP handshake."""
    tcp = None
    if proto == 6:
        tcp = {"syn": syn, "ack": packets - 1 if ack is None else ack, "fin": 0, "rst": 0}
    return {
        "source_ip": src, "destination_ip": dst, "source_port": sport, "destination_port": dport,
        "protocol": proto, "start_time_unix_us": T0 + int(t * SEC), "duration_us": 0,
        "packet_count": packets, "byte_count": size, "vlan_ids": [], "icmpv6": None,
        "tcp_flag_counts": tcp,
    }


@pytest.fixture
def config():
    return copy.deepcopy(config_loader.load_file(ENGINE / "config.toml"))