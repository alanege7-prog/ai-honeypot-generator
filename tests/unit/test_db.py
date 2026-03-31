# tests/unit/test_db.py
import sqlite3
import pytest
from src.logger.db import connect

def test_connect_creates_tables(tmp_path):
    conn = connect(str(tmp_path / "test.db"))
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert "sessions" in tables
    assert "auth_attempts" in tables
    assert "commands" in tables

def test_wal_mode_enabled(tmp_path):
    conn = connect(str(tmp_path / "test.db"))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode == "wal"

def test_foreign_keys_enabled(tmp_path):
    conn = connect(str(tmp_path / "test.db"))
    fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert fk == 1

def test_connect_is_idempotent(tmp_path):
    db_path = str(tmp_path / "test.db")
    connect(db_path)
    connect(db_path)  # second call should not raise — IF NOT EXISTS handles re-init

def test_foreign_key_constraint_enforced(tmp_path):
    conn = connect(str(tmp_path / "test.db"))
    with pytest.raises(Exception):  # IntegrityError
        conn.execute(
            "INSERT INTO auth_attempts (session_id, timestamp, username, password, src_ip) "
            "VALUES ('nonexistent-session', '2024-01-01T00:00:00+00:00', 'root', 'toor', '1.2.3.4')"
        )
        conn.commit()

def test_connect_idempotent_tables_unchanged(tmp_path):
    db_path = str(tmp_path / "test.db")
    connect(db_path)
    conn2 = connect(db_path)
    tables = {row[0] for row in conn2.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()}
    assert tables == {"sessions", "auth_attempts", "commands"}
