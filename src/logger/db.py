"""SQLite connection factory: enables WAL mode, foreign keys, and runs schema migrations."""
import sqlite3

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    src_ip     TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time   TEXT
);

CREATE TABLE IF NOT EXISTS auth_attempts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    timestamp  TEXT NOT NULL,
    username   TEXT NOT NULL,
    password   TEXT NOT NULL,
    src_ip     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commands (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    timestamp        TEXT NOT NULL,
    raw_input        TEXT NOT NULL,
    matched_command  TEXT,
    response_snippet TEXT
);
"""

def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.executescript(_SCHEMA)  # self-commits; run before PRAGMAs
    conn.execute("PRAGMA foreign_keys=ON")
    mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    if mode != "wal":
        raise RuntimeError(f"WAL mode could not be enabled; got '{mode}'")
    return conn
