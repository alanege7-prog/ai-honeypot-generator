# tests/unit/test_writer.py
import sqlite3
import pytest
from src.logger.writer import EventWriter
from src.logger.models import Session, AuthAttempt, Command


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test.db")


async def test_write_session(db_path):
    writer = EventWriter(db_path)
    session = Session(id="s1", src_ip="10.0.0.1", start_time="2024-01-01T00:00:00+00:00")
    await writer.write_session(session)

    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT id, src_ip, end_time FROM sessions WHERE id='s1'").fetchone()
    assert row == ("s1", "10.0.0.1", None)


async def test_write_auth_attempt(db_path):
    writer = EventWriter(db_path)
    await writer.write_session(Session(id="s1", src_ip="10.0.0.1", start_time="2024-01-01T00:00:00+00:00"))
    attempt = AuthAttempt(id=None, session_id="s1", timestamp="2024-01-01T00:00:01+00:00",
                          username="admin", password="pass123", src_ip="10.0.0.1")
    await writer.write_auth_attempt(attempt)

    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT username, password FROM auth_attempts WHERE session_id='s1'").fetchone()
    assert row == ("admin", "pass123")


async def test_write_command(db_path):
    writer = EventWriter(db_path)
    await writer.write_session(Session(id="s1", src_ip="10.0.0.1", start_time="2024-01-01T00:00:00+00:00"))
    cmd = Command(id=None, session_id="s1", timestamp="2024-01-01T00:00:02+00:00",
                  raw_input="ls -la", matched_command="ls", response_snippet="etc  home")
    await writer.write_command(cmd)

    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT raw_input, matched_command FROM commands WHERE session_id='s1'").fetchone()
    assert row == ("ls -la", "ls")


async def test_close_session(db_path):
    writer = EventWriter(db_path)
    await writer.write_session(Session(id="s1", src_ip="10.0.0.1", start_time="2024-01-01T00:00:00+00:00"))
    await writer.close_session("s1", "2024-01-01T01:00:00+00:00")

    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT end_time FROM sessions WHERE id='s1'").fetchone()
    assert row[0] == "2024-01-01T01:00:00+00:00"


async def test_db_error_does_not_propagate(db_path):
    writer = EventWriter(db_path)
    # Insert a session first
    await writer.write_session(Session(id="s1", src_ip="10.0.0.1", start_time="2024-01-01T00:00:00+00:00"))
    # Inserting the same session id again is a PK violation — should be swallowed, not raised
    await writer.write_session(Session(id="s1", src_ip="10.0.0.1", start_time="2024-01-01T00:00:00+00:00"))
    # If we reach here, the error was handled correctly
