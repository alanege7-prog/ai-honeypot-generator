"""Pure command dispatch — no asyncssh dependency. Stateful (tracks cwd). Used by session.py."""
from .filesystem import FakeFilesystem


class FakeShell:
    def __init__(self, filesystem: FakeFilesystem) -> None:
        self._fs = filesystem
        self._cwd = "/root"

    @property
    def cwd(self) -> str:
        return self._cwd

    def handle(self, line: str) -> tuple[str, str | None]:
        """Return (response_text, matched_command_or_None)."""
        line = line.strip()
        if not line:
            return "", None
        parts = line.split()
        cmd = parts[0]
        args = parts[1:]
        return self._dispatch(cmd, args)

    def _dispatch(self, cmd: str, args: list[str]) -> tuple[str, str | None]:
        if cmd == "ls":
            candidates = [a for a in args if not a.startswith("-")]
            path = candidates[0] if candidates else self._cwd
            entries = self._fs.ls(path)
            return "  ".join(entries), "ls"

        if cmd == "cd":
            target = args[0] if args else "/root"
            if not target.startswith("/"):
                target = self._cwd.rstrip("/") + "/" + target
            # Reject paths containing .. — not supported in fake filesystem
            if ".." in target.split("/"):
                return f"bash: cd: {args[0] if args else ''}: No such file or directory", "cd"
            self._cwd = target
            return "", "cd"

        if cmd == "pwd":
            return self._cwd, "pwd"

        if cmd == "cat":
            candidates = [a for a in args if not a.startswith("-")]
            if not candidates:
                return "cat: missing operand", "cat"
            path = candidates[0]
            if not path.startswith("/"):
                path = self._cwd.rstrip("/") + "/" + path
            return self._fs.cat(path), "cat"

        if cmd == "whoami":
            return "root", "whoami"

        if cmd == "id":
            return "uid=0(root) gid=0(root) groups=0(root)", "id"

        if cmd == "uname":
            return "Linux ubuntu-server 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux", "uname"

        if cmd == "ps":
            return (
                "  PID TTY          TIME CMD\n"
                " 1234 pts/0    00:00:00 bash\n"
                " 5678 pts/0    00:00:00 ps"
            ), "ps"

        if cmd == "echo":
            return " ".join(args), "echo"

        if cmd == "history":
            return self._fs.cat("/root/.bash_history"), "history"

        if cmd in ("wget", "curl"):
            raw = args[0] if args else "unknown"
            # Strip scheme (http://, https://, ftp://) for realistic error output
            host = raw.split("://", 1)[-1].split("/")[0] if "://" in raw else raw
            return f"{cmd}: (1) Could not resolve host: {host}", cmd

        if cmd == "sudo":
            return "sudo: This incident will be reported.", "sudo"

        if cmd in ("exit", "logout"):
            return "", cmd

        if cmd == "netstat":
            return (
                "Active Internet connections (only servers)\n"
                "Proto Recv-Q Send-Q Local Address   Foreign Address  State\n"
                "tcp        0      0 0.0.0.0:22      0.0.0.0:*        LISTEN\n"
                "tcp        0      0 0.0.0.0:80      0.0.0.0:*        LISTEN"
            ), "netstat"

        if cmd in ("ifconfig", "ip"):
            return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.0.5  netmask 255.255.255.0", cmd

        return f"bash: {cmd}: command not found", None
