# tests/unit/test_filesystem.py
import pytest
from src.honeypot.filesystem import build_chain, generate_name, FakeFilesystem
from src.honeypot.datagen import FakeDataGen


def test_build_chain_nonempty():
    corpus = ["syslog", "auth.log", "kern.log", "daemon.log", "mail.log"]
    chain = build_chain(corpus)
    assert len(chain) > 0


def test_generate_name_nonempty():
    corpus = ["syslog", "auth.log", "kern.log", "daemon.log", "mail.log"]
    chain = build_chain(corpus)
    for _ in range(20):
        name = generate_name(chain)
        assert len(name) > 0


def test_generate_name_max_length():
    corpus = ["syslog", "auth.log", "kern.log"]
    chain = build_chain(corpus)
    for _ in range(20):
        name = generate_name(chain, max_len=10)
        assert len(name) <= 10


@pytest.fixture
def fs():
    return FakeFilesystem(FakeDataGen())


def test_root_ls(fs):
    entries = fs.ls("/")
    assert "etc" in entries
    assert "home" in entries
    assert "var" in entries
    assert "root" in entries


def test_etc_ls(fs):
    entries = fs.ls("/etc")
    assert "passwd" in entries
    assert "shadow" in entries
    assert "ssh" in entries


def test_var_log_has_entries(fs):
    entries = fs.ls("/var/log")
    assert len(entries) >= 3


def test_cat_passwd_has_root(fs):
    content = fs.cat("/etc/passwd")
    assert "root:x:0:0" in content


def test_cat_authorized_keys_looks_like_key(fs):
    content = fs.cat("/root/.ssh/authorized_keys")
    assert "ssh-rsa" in content


def test_cat_aws_credentials(fs):
    content = fs.cat("/root/.aws/credentials")
    assert "aws_access_key_id" in content
    assert "AKIA" in content


def test_cat_bash_history_has_commands(fs):
    content = fs.cat("/root/.bash_history")
    assert "ls -la" in content


def test_cat_unknown_path_returns_comment(fs):
    content = fs.cat("/etc/unknown_file.conf")
    assert content == "# unknown_file.conf\n"


def test_ls_unknown_path_returns_empty(fs):
    assert fs.ls("/nonexistent") == []


def test_var_log_filenames_are_unique(fs):
    entries = fs.ls("/var/log")
    assert len(entries) == len(set(entries)), "duplicate filenames in /var/log"
