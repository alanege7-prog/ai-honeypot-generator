"""Shared data model: dataclasses used by both the honeypot writer and dashboard reader processes."""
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
    matched_command: Optional[str] = None
    response_snippet: Optional[str] = None
