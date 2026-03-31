"""Fake data generator: produces plausible credentials, IPs, SSH keys, and AWS secrets using Faker."""
import base64
import os
import random
import string

from faker import Faker

_fake = Faker()


class FakeDataGen:
    def username(self) -> str:
        return _fake.user_name()

    def password(self) -> str:
        return _fake.password(length=12, special_chars=True)

    def ip(self) -> str:
        return _fake.ipv4_private()

    def hostname(self) -> str:
        return _fake.hostname()

    def fake_ssh_pubkey(self) -> str:
        key_data = base64.b64encode(os.urandom(48)).decode()
        comment = f"{_fake.user_name()}@{_fake.hostname()}"
        return f"ssh-rsa AAAA{key_data} {comment}"

    def aws_access_key(self) -> str:
        chars = string.ascii_uppercase + string.digits
        return "AKIA" + "".join(random.choices(chars, k=16))

    def aws_secret_key(self) -> str:
        chars = string.ascii_letters + string.digits + "+/"
        return "".join(random.choices(chars, k=40))
