# tests/integration/test_honeypot.py
"""End-to-end integration tests: real asyncssh client → HoneypotServer → SQLite."""
import asyncio
import sqlite3
import asyncssh
from src.logger.writer import EventWriter
from src.honeypot.filesystem import FakeFilesystem
from src.honeypot.datagen import FakeDataGen
from src.honeypot.server import HoneypotServer


async def _make_server(tmp_path):
    db_path = str(tmp_path / "test.db")
    writer = EventWriter(db_path)
    filesystem = FakeFilesystem(FakeDataGen())
    host_key = asyncssh.generate_private_key("ssh-rsa")
    server = await asyncssh.create_server(
        lambda: HoneypotServer(writer, filesystem),
        host="127.0.0.1",
        port=0,
        server_host_keys=[host_key],
    )
    port = server.sockets[0].getsockname()[1]
    return server, port, db_path


async def test_session_written_on_connect(tmp_path):
    server, port, db_path = await _make_server(tmp_path)
    try:
        conn = await asyncssh.connect(
            "127.0.0.1", port, username="root", password="toor", known_hosts=None,
        )
        await asyncio.sleep(0.3)
        conn.close()
        await asyncio.sleep(0.3)
    finally:
        server.close()
        await server.wait_closed()

    db = sqlite3.connect(db_path)
    count = db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    assert count == 1


async def test_auth_attempt_logged(tmp_path):
    server, port, db_path = await _make_server(tmp_path)
    try:
        conn = await asyncssh.connect(
            "127.0.0.1", port, username="admin", password="hunter2", known_hosts=None,
        )
        await asyncio.sleep(0.3)
        conn.close()
        await asyncio.sleep(0.3)
    finally:
        server.close()
        await server.wait_closed()

    db = sqlite3.connect(db_path)
    row = db.execute("SELECT username, password FROM auth_attempts").fetchone()
    assert row == ("admin", "hunter2")


async def test_session_end_time_set_on_disconnect(tmp_path):
    server, port, db_path = await _make_server(tmp_path)
    try:
        conn = await asyncssh.connect(
            "127.0.0.1", port, username="root", password="pass", known_hosts=None,
        )
        await asyncio.sleep(0.2)
        conn.close()
        await asyncio.sleep(0.4)
    finally:
        server.close()
        await server.wait_closed()

    db = sqlite3.connect(db_path)
    row = db.execute("SELECT end_time FROM sessions").fetchone()
    assert row[0] is not None


async def test_command_logged_via_shell(tmp_path):
    server, port, db_path = await _make_server(tmp_path)
    try:
        async with asyncssh.connect(
            "127.0.0.1", port, username="root", password="pass", known_hosts=None,
        ) as conn:
            async with conn.create_process("", term_type="vt100") as process:
                await asyncio.sleep(0.3)
                process.stdin.write("whoami\n")
                await asyncio.sleep(0.4)
    finally:
        server.close()
        await server.wait_closed()

    await asyncio.sleep(0.3)
    db = sqlite3.connect(db_path)
    row = db.execute("SELECT raw_input FROM commands WHERE raw_input='whoami'").fetchone()
    assert row is not None
