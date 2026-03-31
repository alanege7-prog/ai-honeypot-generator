# tests/unit/test_reader.py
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
    assert sessions[0].id == "s2"  # Jan 2 is most recent — DESC order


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
    assert attempts[0].username == "root"    # earlier timestamp
    assert attempts[1].username == "admin"   # later timestamp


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
