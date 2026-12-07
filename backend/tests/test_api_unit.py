import pytest
from unittest.mock import patch, MagicMock
from app import app

@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

def test_invalid_pagination_returns_400(client):
    res = client.get("/alerts?page=notanumber")
    assert res.status_code == 400

    res_zero = client.get("/alerts?page=0")
    assert res_zero.status_code == 400

    res_size = client.get("/alerts?size=500")
    assert res_size.status_code == 400

    res_ip = client.get("/alerts?sourceIp=not-an-ip")
    assert res_ip.status_code == 400

def test_config_put_requires_admin_token(client):
    res = client.put("/config/detection", json={"window_seconds": 15})
    assert res.status_code in (401, 403)

def test_oversized_payload_returns_413(client):
    huge_payload = {"data": "x" * (2 * 1024 * 1024)}
    res = client.post("/auth/login", json=huge_payload)
    assert res.status_code == 413

@patch("blueprints.alerts.psycopg2.connect")
def test_get_alerts_success(mock_connect, client):
    mock_cur = MagicMock()
    mock_cur.fetchone.return_value = {"count": 0}
    mock_cur.fetchall.return_value = []
    mock_connect.return_value.cursor.return_value = mock_cur

    res = client.get("/alerts?severity=HIGH&size=10")
    assert res.status_code == 200
    assert res.get_json()["total"] == 0