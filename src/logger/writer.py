"""Async-safe event writer: used exclusively by the honeypot process to persist events."""
import sqlite3
import sys
import asyncio
from .db import connect
from .models import Session, AuthAttempt, Command


class EventWriter:
    def __init__(self, db_path: str) -> None:
        self._conn = connect(db_path)
        self._lock = asyncio.Lock()

    async def write_session(self, session: Session) -> None:
        async with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO sessions (id, src_ip, start_time) VALUES (?, ?, ?)",
                    (session.id, session.src_ip, session.start_time),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                print(f"[writer] DB error in write_session: {exc}", file=sys.stderr)

    async def write_auth_attempt(self, attempt: AuthAttempt) -> None:
        async with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO auth_attempts (session_id, timestamp, username, password, src_ip) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (attempt.session_id, attempt.timestamp, attempt.username, attempt.password, attempt.src_ip),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                print(f"[writer] DB error in write_auth_attempt: {exc}", file=sys.stderr)

    async def write_command(self, command: Command) -> None:
        async with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO commands (session_id, timestamp, raw_input, matched_command, response_snippet) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (command.session_id, command.timestamp, command.raw_input,
                     command.matched_command, command.response_snippet),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                print(f"[writer] DB error in write_command: {exc}", file=sys.stderr)

    async def close_session(self, session_id: str, end_time: str) -> None:
        async with self._lock:
            try:
                result = self._conn.execute(
                    "UPDATE sessions SET end_time = ? WHERE id = ?",
                    (end_time, session_id),
                )
                self._conn.commit()
                if result.rowcount == 0:
                    print(f"[writer] close_session: no session found for id={session_id!r}", file=sys.stderr)
            except sqlite3.Error as exc:
                print(f"[writer] DB error in close_session: {exc}", file=sys.stderr)
