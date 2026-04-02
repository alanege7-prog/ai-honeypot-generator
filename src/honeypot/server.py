"""asyncssh SSH honeypot server: logs all connections and credentials, presents fake shell."""
import asyncio
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import asyncssh

from src.logger.models import AuthAttempt, Session
from src.logger.writer import EventWriter
from .datagen import FakeDataGen
from .filesystem import FakeFilesystem
from .session import FakeShellSession

_HOST_KEY_PATH = Path("ssh_host_key")


class HoneypotServer(asyncssh.SSHServer):
    def __init__(self, writer: EventWriter, filesystem: FakeFilesystem) -> None:
        self._writer = writer
        self._filesystem = filesystem
        self._session_id = str(uuid.uuid4())
        self._src_ip = "unknown"

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        self._src_ip = peer[0] if peer else "unknown"
        now = datetime.now(timezone.utc).isoformat()
        asyncio.ensure_future(
            self._writer.write_session(Session(
                id=self._session_id,
                src_ip=self._src_ip,
                start_time=now,
            ))
        )

    def begin_auth(self, username: str) -> bool:
        return True  # always require auth so credentials are captured

    def password_auth_supported(self) -> bool:
        return True  # enable password authentication

    def validate_password(self, username: str, password: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        asyncio.ensure_future(
            self._writer.write_auth_attempt(AuthAttempt(
                id=None,
                session_id=self._session_id,
                timestamp=now,
                username=username,
                password=password,
                src_ip=self._src_ip,
            ))
        )
        return True  # always accept

    def session_requested(self) -> FakeShellSession:
        return FakeShellSession(self._session_id, self._writer, self._filesystem, self._src_ip)

    def connection_lost(self, exc: Exception | None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        asyncio.ensure_future(
            self._writer.close_session(self._session_id, now)
        )


async def run(host: str = "0.0.0.0", port: int = 2222, db_path: str = "honeypot.db") -> None:
    if not _HOST_KEY_PATH.exists():
        key = asyncssh.generate_private_key("ssh-rsa")
        _HOST_KEY_PATH.write_bytes(key.export_private_key())

    writer = EventWriter(db_path)
    filesystem = FakeFilesystem(FakeDataGen())

    await asyncssh.create_server(
        lambda: HoneypotServer(writer, filesystem),
        host=host,
        port=port,
        server_host_keys=[str(_HOST_KEY_PATH)],
    )
    print(f"[honeypot] listening on {host}:{port}")
    await asyncio.get_event_loop().create_future()  # run forever


if __name__ == "__main__":
    from src.config import DB_PATH, SSH_PORT
    asyncio.run(run(port=SSH_PORT, db_path=DB_PATH))
