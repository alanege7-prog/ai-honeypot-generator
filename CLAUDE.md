# ai-honeypot-generator

## Project Overview

AI-driven SSH honeypot for a cybersecurity portfolio. Two-process architecture sharing a SQLite database in WAL mode.

## Architecture

- **Honeypot process** (`src/honeypot/`): `asyncssh` SSH stub. Accepts all credentials, presents a fake shell.
- **Logger layer** (`src/logger/`): SQLite schema, async writer (honeypot), read-only reader (dashboard).
- **Dashboard process** (`src/dashboard/`): FastAPI read-only API, API key auth middleware.

## Key Conventions

- All config from `.env` via `src/config.py` using `python-dotenv`. Never hardcode ports, paths, or keys.
- No raw SQL outside `src/logger/` — all queries go through `reader.py` or `writer.py`.
- Session exceptions must never crash the SSH server process — always caught at the session handler level.
- Dashboard has zero write endpoints. Never add them without explicit discussion.
- SQLite WAL mode — both processes can read/write concurrently without locking.

## Testing

- `pytest` + `pytest-asyncio` (asyncio_mode = "auto")
- Use real in-memory SQLite for tests — no mocking the DB layer.
- SSH integration tests connect to a test server instance on a random port.
- Dashboard route tests use `httpx.AsyncClient`.

## Running

```bash
# Honeypot
python -m src.honeypot.server

# Dashboard
python -m src.dashboard.main
```

## Security Reminders

- Never commit `.env`
- Dashboard binds to 127.0.0.1 only
- No user input touches SQL directly — parameterized queries only
