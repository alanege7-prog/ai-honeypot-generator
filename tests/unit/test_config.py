import os
import importlib
import pytest

def test_config_reads_from_env(monkeypatch):
    monkeypatch.setenv("API_KEY", "test-key-abc")
    monkeypatch.setenv("DB_PATH", "custom.db")
    monkeypatch.setenv("SSH_PORT", "2222")
    monkeypatch.setenv("DASHBOARD_HOST", "127.0.0.1")
    monkeypatch.setenv("DASHBOARD_PORT", "8000")

    import src.config as cfg
    importlib.reload(cfg)

    assert cfg.API_KEY == "test-key-abc"
    assert cfg.DB_PATH == "custom.db"
    assert cfg.SSH_PORT == 2222
    assert cfg.DASHBOARD_HOST == "127.0.0.1"
    assert cfg.DASHBOARD_PORT == 8000

def test_config_defaults(monkeypatch):
    monkeypatch.setenv("API_KEY", "key")
    monkeypatch.delenv("DB_PATH", raising=False)
    monkeypatch.delenv("SSH_PORT", raising=False)
    monkeypatch.delenv("DASHBOARD_HOST", raising=False)
    monkeypatch.delenv("DASHBOARD_PORT", raising=False)

    import src.config as cfg
    importlib.reload(cfg)

    assert cfg.DB_PATH == "honeypot.db"
    assert cfg.SSH_PORT == 2222
    assert cfg.DASHBOARD_HOST == "127.0.0.1"
    assert cfg.DASHBOARD_PORT == 8000

def test_config_raises_when_api_key_missing(monkeypatch):
    monkeypatch.delenv("API_KEY", raising=False)
    import src.config as cfg
    with pytest.raises(KeyError):
        importlib.reload(cfg)
