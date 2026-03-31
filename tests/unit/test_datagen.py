# tests/unit/test_datagen.py
import ipaddress
import pytest
from src.honeypot.datagen import FakeDataGen


@pytest.fixture
def gen():
    return FakeDataGen()


def test_username_nonempty(gen):
    assert len(gen.username()) > 0


def test_password_has_length(gen):
    p = gen.password()
    assert len(p) >= 12
    special_chars = set("!@#$%^&*()-_=+[]{}|;:,.<>?")
    assert any(c in special_chars for c in p), "password must contain at least one special character"


def test_ip_is_valid(gen):
    ip = gen.ip()
    ipaddress.ip_address(ip)  # raises if invalid


def test_hostname_nonempty(gen):
    assert len(gen.hostname()) > 0


def test_ssh_pubkey_format(gen):
    key = gen.fake_ssh_pubkey()
    assert key.startswith("ssh-rsa AAAA")
    assert "@" in key


def test_aws_access_key_format(gen):
    k = gen.aws_access_key()
    assert k.startswith("AKIA")
    assert len(k) == 20


def test_aws_secret_key_length(gen):
    assert len(gen.aws_secret_key()) == 40
