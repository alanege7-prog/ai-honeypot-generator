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

def test_auth_attempt_asdict_roundtrip():
    a = AuthAttempt(
        id=42,
        session_id="s1",
        timestamp="2024-01-01T00:00:00+00:00",
        username="root",
        password="toor",
        src_ip="1.2.3.4",
    )
    d = dataclasses.asdict(a)
    assert d["id"] == 42
    assert d["username"] == "root"
    assert d["session_id"] == "s1"


def test_command_asdict_with_none_fields():
    c = Command(
        id=None,
        session_id="s1",
        timestamp="2024-01-01T00:00:00+00:00",
        raw_input="nmap -sV",
    )
    d = dataclasses.asdict(c)
    assert d["matched_command"] is None
    assert d["response_snippet"] is None
    assert d["raw_input"] == "nmap -sV"
