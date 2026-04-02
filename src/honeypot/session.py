"""asyncssh SSHServerSession wrapper: thin glue between asyncssh and FakeShell."""
import asyncio
import sys
from datetime import datetime, timezone

import asyncssh

from src.logger.models import Command
from src.logger.writer import EventWriter
from .shell import FakeShell
from .filesystem import FakeFilesystem

_BANNER = (
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
    "\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n"
    "\r\n"
)


class FakeShellSession(asyncssh.SSHServerSession):
    def __init__(
        self,
        session_id: str,
        writer: EventWriter,
        filesystem: FakeFilesystem,
        src_ip: str,
    ) -> None:
        self._session_id = session_id
        self._writer = writer
        self._shell = FakeShell(filesystem)
        self._src_ip = src_ip
        self._chan: asyncssh.SSHServerChannel | None = None
        self._buf = ""

    def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
        self._chan = chan

    def shell_requested(self) -> bool:
        return True

    def session_started(self) -> None:
        if self._chan is None:
            raise RuntimeError("session_started called before connection_made")
        self._chan.write(_BANNER)
        self._chan.write(f"Last login: Mon Jan 15 03:22:11 2024 from {self._src_ip}\r\n")
        self._prompt()

    def _prompt(self) -> None:
        if self._chan is None:
            return  # channel not yet established
        self._chan.write(f"root@ubuntu-server:{self._shell.cwd}# ")

    def data_received(self, data: str, datatype: asyncssh.DataType) -> None:
        self._buf += data
        while "\r\n" in self._buf or "\n" in self._buf or "\r" in self._buf:
            for sep in ("\r\n", "\n", "\r"):
                if sep in self._buf:
                    line, self._buf = self._buf.split(sep, 1)
                    self._handle_line(line)
                    break

    def _handle_line(self, line: str) -> None:
        if self._chan is None:
            return  # channel not yet established
        try:
            response, matched = self._shell.handle(line)
            if response:
                self._chan.write(response.replace("\n", "\r\n") + "\r\n")
            now = datetime.now(timezone.utc).isoformat()
            asyncio.create_task(
                self._writer.write_command(Command(
                    id=None,
                    session_id=self._session_id,
                    timestamp=now,
                    raw_input=line,
                    matched_command=matched,
                    response_snippet=response[:200] if response else None,
                ))
            )
            if matched in ("exit", "logout"):
                self._chan.close()
                return
        except Exception as exc:
            print(f"[session] error handling line {line!r}: {exc}", file=sys.stderr)
        self._prompt()

    def connection_lost(self, exc: Exception | None) -> None:
        pass  # end_time updated by HoneypotServer.connection_lost
