"""Dashboard integration tests: API key auth, all routes, correct response shapes."""
import pytest
from fastapi.testclient import TestClient
from src.logger.db import connect
from src.dashboard import main as dashboard_main


@pytest.fixture
def app_client(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    conn = connect(db_path)
    conn.execute("INSERT INTO sessions VALUES ('s1','10.0.0.1','2024-01-01T00:00:00+00:00','2024-01-01T01:00:00+00:00')")
    conn.execute("INSERT INTO auth_attempts VALUES (NULL,'s1','2024-01-01T00:00:01+00:00','root','toor','10.0.0.1')")
    conn.execute("INSERT INTO commands VALUES (NULL,'s1','2024-01-01T00:00:05+00:00','ls -la','ls','etc  home  var')")
    conn.execute("INSERT INTO commands VALUES (NULL,'s1','2024-01-01T00:00:06+00:00','cat /etc/passwd','cat','root:x:0:0')")
    conn.commit()
    conn.close()

    app = dashboard_main.create_app(db_path=db_path, api_key="test-api-key")
    return TestClient(app)


def test_health_no_auth(app_client):
    resp = app_client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_missing_api_key_returns_401(app_client):
    resp = app_client.get("/sessions/")
    assert resp.status_code == 401


def test_wrong_api_key_returns_401(app_client):
    resp = app_client.get("/sessions/", headers={"X-API-Key": "wrong"})
    assert resp.status_code == 401


def test_list_sessions(app_client):
    resp = app_client.get("/sessions/", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["id"] == "s1"


def test_get_session_detail(app_client):
    resp = app_client.get("/sessions/s1", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["session"]["src_ip"] == "10.0.0.1"
    assert len(data["auth_attempts"]) == 1
    assert len(data["commands"]) == 2


def test_get_session_not_found(app_client):
    resp = app_client.get("/sessions/nonexistent", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 404


def test_attacker_stats(app_client):
    resp = app_client.get("/sessions/stats", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["src_ip"] == "10.0.0.1"


def test_top_commands(app_client):
    resp = app_client.get("/commands/top", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) >= 1
    assert "command" in data[0]
    assert "count" in data[0]


def test_session_commands(app_client):
    resp = app_client.get("/commands/s1", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2
    assert data[0]["raw_input"] == "ls -la"
