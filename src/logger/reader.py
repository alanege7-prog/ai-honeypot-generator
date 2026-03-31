"""Read-only query interface: used exclusively by the dashboard process."""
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

    def close(self) -> None:
        self._conn.close()
