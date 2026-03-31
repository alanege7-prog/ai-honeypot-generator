"""Fake data generator: produces plausible credentials, IPs, SSH keys, and AWS secrets using Faker."""
import base64
import os
import random
import string

from faker import Faker


class FakeDataGen:
    def __init__(self) -> None:
        self._fake = Faker()

    def username(self) -> str:
        return self._fake.user_name()

    def password(self) -> str:
        return self._fake.password(length=12, special_chars=True)

    def ip(self) -> str:
        # Private IPs are intentional: used in filesystem content (bash_history, hosts)
        # where internal network addresses are realistic for a corporate environment.
        return self._fake.ipv4_private()

    def hostname(self) -> str:
        return self._fake.hostname()

    def fake_ssh_pubkey(self) -> str:
        key_data = base64.b64encode(os.urandom(48)).decode()
        comment = f"{self._fake.user_name()}@{self._fake.hostname()}"
        return f"ssh-rsa AAAA{key_data} {comment}"

    def aws_access_key(self) -> str:
        chars = string.ascii_uppercase + string.digits
        return "AKIA" + "".join(random.choices(chars, k=16))

    def aws_secret_key(self) -> str:
        chars = string.ascii_letters + string.digits + "+/"
        return "".join(random.choices(chars, k=40))
