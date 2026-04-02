"""Sessions router: list sessions, session detail with auth attempts and commands, attacker stats."""
import dataclasses
from fastapi import APIRouter, HTTPException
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
