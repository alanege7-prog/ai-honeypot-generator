"""Commands router: top commands across all sessions, and commands for a specific session."""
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
