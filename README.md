# ai-honeypot-generator

An AI-driven SSH honeypot for my cybersecurity portfolio. Presents a convincing fake Linux environment to attackers, logs all interaction to SQLite, and exposes a read-only FastAPI dashboard for monitoring.

## Architecture

Two processes share a single SQLite database (WAL mode):

- **Honeypot process** — `asyncssh` SSH stub on port 2222. Accepts all credentials, presents a fake interactive shell backed by a procedurally generated filesystem (Markov chains) and fake sensitive data (Faker).
- **Dashboard process** — FastAPI read-only API on port 8000 (behind nginx). API key protected. Shows attacker sessions, auth attempts, and command history.

## Project Structure

```
src/
  honeypot/       # SSH stub, fake shell, filesystem generator, data generator
  logger/         # SQLite schema, async writer, read-only query interface
  dashboard/      # FastAPI app, API key middleware, read-only routers
tests/
  unit/
  integration/
docs/
  superpowers/specs/   # Architecture design docs
```

## Quick Start

```bash
# Install dependencies
pip install -e ".[dev]"

# Copy and configure environment
cp .env.example .env

# Run honeypot process
python -m src.honeypot.server

# Run dashboard process (separate terminal)
python -m src.dashboard.main
```

## Requirements

- Python 3.11+
- Port 2222 open for SSH traffic
- nginx recommended as reverse proxy for the dashboard

## Security Notes

- Run as an unprivileged user — port 2222 requires no root
- Dashboard binds to `127.0.0.1` only; expose via nginx with TLS
- API key stored in `.env` — never commit `.env`
