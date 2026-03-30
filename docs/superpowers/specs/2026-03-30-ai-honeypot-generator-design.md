# ai-honeypot-generator — Architecture Design

**Date:** 2026-03-30
**Status:** Approved

---

## 1. Overview

An AI-driven SSH honeypot system for a cybersecurity portfolio. The system presents a convincing fake Linux environment to attackers via an SSH stub, logs all interaction (credentials, commands, session metadata) to SQLite, and exposes a read-only FastAPI dashboard for operator monitoring.

**Deployment target:** Self-hosted VPS, internet-facing.
**Attack surface:** SSH stub on port 2222.
**Dashboard:** Read-only FastAPI API on port 8000, behind nginx, API key protected.

---

## 2. Architecture

Two long-running processes sharing a single SQLite database in WAL mode:

```
Internet
   │
   ▼ (port 2222)
┌─────────────────────────────────────┐
│  honeypot process                   │
│  ┌────────────┐  ┌───────────────┐  │
│  │ asyncssh   │→ │ SessionLogger │→─┼──┐
│  │ SSH stub   │  │ (SQLite WAL)  │  │  │
│  └────────────┘  └───────────────┘  │  │
│       ↓uses                         │  │
│  ┌─────────────────────────────┐    │  │
│  │ FakeFilesystem (Markov)     │    │  │
│  │ FakeDataGen (Faker)         │    │  │
│  └─────────────────────────────┘    │  │
└─────────────────────────────────────┘  │
                                         │ shared SQLite (WAL)
┌─────────────────────────────────────┐  │
│  dashboard process (FastAPI)        │  │
│  ┌──────────────┐  ┌─────────────┐  │  │
│  │ API key auth │  │ Read-only   │←─┼──┘
│  │ middleware   │  │ DB queries  │  │
│  └──────────────┘  └─────────────┘  │
└─────────────────────────────────────┘
   ▲ (port 8000, nginx reverse proxy)
Operator browser
```

---

## 3. Module Breakdown

### `src/honeypot/`
- **`server.py`** — `asyncssh` server entry point. Listens on port 2222. Handles auth (always accepts after logging the attempt). Spawns a `SessionHandler` per connection. Generates and persists SSH host key on first run.
- **`session.py`** — Fake interactive shell. Presents a bash-like prompt. Accepts commands, returns plausible fake output from a command handler dict. Logs every command via `writer.py`.
- **`filesystem.py`** — `FakeFilesystem` class. Builds an in-memory directory tree from curated hardcoded templates (`/etc`, `/home/ubuntu`, `/var/log`, `/root`). Uses a Markov chain over a filename corpus to generate believable variation in filenames and file content snippets.
- **`datagen.py`** — `FakeDataGen` class. Generates fake credentials, IPs, hostnames, SSH keys, and config file content using `Faker`. Consumed by `filesystem.py` to populate file contents.

### `src/logger/`
- **`db.py`** — SQLite connection manager. Enables WAL mode. Runs versioned schema migrations from SQL strings on startup.
- **`models.py`** — Dataclasses: `Session`, `AuthAttempt`, `Command`.
- **`writer.py`** — Async-safe event writer. Used exclusively by the honeypot process.
- **`reader.py`** — Read-only query interface. Used exclusively by the dashboard process. All queries are parameterized — no raw SQL exposed to callers.

### `src/dashboard/`
- **`main.py`** — FastAPI app. API key middleware. Mounts routers. Binds to `127.0.0.1`.
- **`routers/sessions.py`** — Session list, session detail, attacker stats endpoints.
- **`routers/commands.py`** — Command history, top commands, attacker timelines.
- **`routers/health.py`** — `/health` endpoint (no auth required).

### `src/config.py`
Single config module. Reads all settings from `.env` via `python-dotenv`: `API_KEY`, `DB_PATH`, `SSH_PORT`, `DASHBOARD_HOST`, `DASHBOARD_PORT`.

---

## 4. SQLite Schema

```sql
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,   -- UUID
    src_ip      TEXT NOT NULL,
    start_time  TEXT NOT NULL,      -- ISO8601
    end_time    TEXT                -- NULL until disconnect
);

CREATE TABLE auth_attempts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES sessions(id),
    timestamp       TEXT NOT NULL,
    username        TEXT NOT NULL,
    password        TEXT NOT NULL,
    src_ip          TEXT NOT NULL
);

CREATE TABLE commands (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    timestamp        TEXT NOT NULL,
    raw_input        TEXT NOT NULL,
    matched_command  TEXT,          -- NULL if unrecognized
    response_snippet TEXT
);
```

WAL mode enabled on connection: `PRAGMA journal_mode=WAL`.

---

## 5. Data Flow

**Auth attempt:**
1. Attacker connects → `asyncssh` calls auth handler in `server.py`
2. `AuthAttempt` written via `writer.py` (timestamp, src_ip, username, password)
3. Connection always accepted

**Session + command:**
1. Shell request → `session.py` writes `Session` (session_id, src_ip, start_time)
2. Each command → matched against handler dict → fake response returned → `Command` written
3. Disconnect → `Session.end_time` updated

**Dashboard reads:**
- All queries via `reader.py` methods only
- No write path in dashboard process

---

## 6. Error Handling & Security

**Honeypot process:**
- All session exceptions caught at handler level — a crashing session never kills the server
- DB write failures logged to stderr; no fallback (SQLite on local disk is reliable)
- SSH host key generated once on first run, persisted to disk (gitignored)
- Runs as unprivileged user on port 2222 (no root required)

**Dashboard process:**
- API key checked via FastAPI middleware on every request; missing/wrong key → 401
- Binds to `127.0.0.1` only; nginx handles TLS and public exposure
- No write endpoints — CSRF not a concern
- All DB access via `reader.py` parameterized queries only

**Shared:**
- `.env` holds secrets — gitignored
- `config.py` is the single source of truth for all configuration

---

## 7. Testing Strategy

**Unit tests (`tests/unit/`):**
- `filesystem.py` — generated tree contains expected paths; Markov output is non-empty
- `datagen.py` — Faker outputs are correct types (valid IPs, etc.)
- `models.py` — dataclass serialization round-trips
- `reader.py` — query methods against an in-memory SQLite DB

**Integration tests (`tests/integration/`):**
- Full SSH connect → auth attempt logged → command sent → command logged → session closed → `end_time` set
- `asyncssh` client connecting to a test server on a random port
- Dashboard routes return correct shape against a seeded test DB

**Tooling:** `pytest` + `pytest-asyncio` (asyncio_mode=auto), `httpx.AsyncClient` for FastAPI tests. Real in-memory SQLite — no DB mocking.

---

## 8. Out of Scope

- Load/stress testing
- Live config changes via dashboard
- Multiple attack surface types (FTP, SMB, web)
- Persistent attacker fingerprinting across sessions
