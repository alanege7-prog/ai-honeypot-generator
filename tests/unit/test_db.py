# tests/unit/test_db.py
import sqlite3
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
    connect(db_path)
