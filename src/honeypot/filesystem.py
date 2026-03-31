"""Fake filesystem: in-memory directory tree with Markov-generated filenames and curated file content."""
import random
from collections import defaultdict

from .datagen import FakeDataGen


def build_chain(corpus: list[str], order: int = 2) -> dict[str, list[str]]:
    chain: dict[str, list[str]] = defaultdict(list)
    for word in corpus:
        padded = "^" * order + word + "$"
        for i in range(len(padded) - order):
            key = padded[i : i + order]
            chain[key].append(padded[i + order])
    return dict(chain)


def generate_name(chain: dict[str, list[str]], order: int = 2, max_len: int = 20) -> str:
    key = "^" * order
    result: list[str] = []
    for _ in range(max_len):
        choices = chain.get(key, [])
        if not choices:
            break
        next_char = random.choice(choices)
        if next_char == "$":
            break
        result.append(next_char)
        key = key[1:] + next_char
    return "".join(result)


_LOG_CORPUS = [
    "syslog", "auth.log", "kern.log", "daemon.log", "mail.log",
    "cron.log", "boot.log", "dpkg.log", "apt.log", "ufw.log",
    "faillog", "lastlog", "access.log", "error.log", "debug",
]

_SCRIPT_CORPUS = [
    "backup.sh", "deploy.sh", "setup.sh", "install.sh", "update.sh",
    "monitor.sh", "cleanup.sh", "start.sh", "cron_job.sh", "check_disk.sh",
]


class FakeFilesystem:
    def __init__(self, data: FakeDataGen | None = None) -> None:
        self._data = data or FakeDataGen()
        _log_chain = build_chain(_LOG_CORPUS)
        _script_chain = build_chain(_SCRIPT_CORPUS)
        seen: set[str] = set()
        log_names = []
        while len(log_names) < 5:
            name = generate_name(_log_chain) or f"log{len(log_names)}"
            if name not in seen:
                seen.add(name)
                log_names.append(name)

        seen = set()
        script_names = []
        while len(script_names) < 3:
            name = generate_name(_script_chain) or f"script{len(script_names)}.sh"
            if name not in seen:
                seen.add(name)
                script_names.append(name)
        d = self._data
        self._tree: dict[str, list[str]] = {
            "/": ["etc", "home", "var", "root", "tmp", "usr", "bin", "sbin"],
            "/etc": ["passwd", "shadow", "hosts", "hostname", "ssh", "cron.d", "environment"],
            "/etc/ssh": ["sshd_config", "ssh_config", "authorized_keys"],
            "/home": ["ubuntu"],
            "/home/ubuntu": [".bashrc", ".bash_history", ".ssh", "scripts"],
            "/home/ubuntu/.ssh": ["authorized_keys", "known_hosts", "id_rsa", "id_rsa.pub"],
            "/home/ubuntu/scripts": script_names,
            "/var": ["log", "www", "tmp"],
            "/var/log": log_names,
            "/root": [".bashrc", ".bash_history", ".ssh", ".aws"],
            "/root/.ssh": ["authorized_keys", "id_rsa", "id_rsa.pub"],
            "/root/.aws": ["credentials", "config"],
            "/tmp": [],
        }

    def ls(self, path: str) -> list[str]:
        return list(self._tree.get(path, []))

    def cat(self, path: str) -> str:
        name = path.rsplit("/", 1)[-1]
        d = self._data

        if name == "passwd":
            lines = ["root:x:0:0:root:/root:/bin/bash"]
            for _ in range(4):
                u = d.username()
                lines.append(f"{u}:x:1000:1000:{u}:/home/{u}:/bin/bash")
            return "\n".join(lines)

        if name == "shadow":
            return "root:$6$rounds=5000$salt$hashedpassword:19000:0:99999:7:::\n"

        if name == "authorized_keys":
            return "\n".join([d.fake_ssh_pubkey() for _ in range(2)])

        if name == "id_rsa.pub":
            return d.fake_ssh_pubkey()

        if name == "id_rsa":
            return "-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]\n-----END RSA PRIVATE KEY-----\n"

        if name == "credentials":
            return (
                f"[default]\n"
                f"aws_access_key_id = {d.aws_access_key()}\n"
                f"aws_secret_access_key = {d.aws_secret_key()}\n"
            )

        if name == "config" and ".aws" in path:
            return "[default]\nregion = us-east-1\noutput = json\n"

        if name == ".bash_history":
            cmds = [
                "ls -la", "cd /etc", "cat /etc/passwd", "sudo su",
                f"ssh {d.username()}@{d.ip()}", "ps aux", "netstat -tulpn",
                "wget http://updates.example.com/setup.sh",
                "chmod +x setup.sh && ./setup.sh",
                "history -c",
            ]
            return "\n".join(cmds)

        if name == "sshd_config":
            return "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\n"

        if name == "hosts":
            return f"127.0.0.1 localhost\n{d.ip()} {d.hostname()}\n"

        if name == "hostname":
            return "ubuntu-server\n"

        return f"# {name}\n"
