# SPDX-License-Identifier: GPL-2.0-only
"""Client for ephemeral netconsole capture over pinned OpenSSH."""

import hashlib
import json
import os
import re
import secrets
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import receiver
from .session import Session

SSH = "/usr/bin/ssh"
# The command is constant. All code, secrets, names and payloads travel over stdin.
_BOOTSTRAP = "/usr/bin/python3 -I -c 'import sys; f=sys.stdin.buffer; exec(f.read(int(f.readline()))); serve()'"


@dataclass(frozen=True, kw_only=True)
class Remote:
    """A dedicated receiver account and an existing local private state directory."""

    host: str
    port: int
    user: str
    key: Path
    known_hosts: Path
    directory: Path
    state: Path

    def __post_init__(self) -> None:
        receiver.endpoint(self.host, self.port)
        if not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", self.user):
            raise ValueError("Invalid account")
        if not self.directory.is_absolute() or ".." in self.directory.parts:
            raise ValueError("Absolute remote directory required")
        validate_state(self.state)
        self._credentials()

    def _credentials(self) -> None:
        for path, mask in ((self.key, 0o077), (self.known_hosts, 0o022)):
            if (
                not re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(path))
                or path.resolve() != path
                or not path.is_file()
                or path.stat().st_mode & mask
                or path.stat().st_uid != os.getuid()
            ):
                raise PermissionError("Unsafe SSH credentials")

    def _call(
        self,
        session: Session,
        action: str,
        payload: bytes = b"",
        timeout: float = 30,
        **options: Any,
    ) -> tuple[receiver.Metadata, bytes]:
        self._credentials()
        command = [
            SSH,
            "-T",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            f"UserKnownHostsFile={self.known_hosts}",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "ConnectTimeout=5",
            "-i",
            str(self.key),
            "-p",
            str(self.port),
            f"{self.user}@{self.host}",
            _BOOTSTRAP,
        ]
        source = Path(receiver.__file__).read_bytes()
        request = dict(
            version=receiver.VERSION,
            session=session.session,
            action=action,
            directory=str(self.directory),
            **options,
        )
        packet = (
            str(len(source)).encode()
            + b"\n"
            + source
            + json.dumps(request).encode()
            + b"\n"
            + payload
        )
        result = subprocess.run(
            command, input=packet, stdout=subprocess.PIPE, check=True, timeout=timeout
        )
        line, sep, body = result.stdout.partition(b"\n")
        header = json.loads(line)
        if (
            not sep
            or not isinstance(header, dict)
            or header.get("version") != receiver.VERSION
            or header.get("session") != session.session
            or header.get("action") != action
            or not isinstance(header.get("info"), dict)
            or len(body) > receiver.MAX_BYTES
            or header.get("digest") != hashlib.sha256(body).hexdigest()
        ):
            raise ValueError("Invalid receiver response")
        return header["info"], body

    def start(
        self, session: Session, port: int, source: receiver.Endpoint, lifetime: int
    ) -> None:
        """Checkpoint the ownership secret before launching a single receiver."""
        listen = receiver.endpoint(self.host, port)
        receiver.endpoint(*source)
        if type(lifetime) is not int or not 1 <= lifetime <= 86400:
            raise ValueError("Invalid lifetime")
        self._credentials()
        session.save(self.state)
        secret = secrets.token_hex(32)
        receiver.store(self.state / (session.session + ".owner"), secret.encode())
        self._call(
            session,
            "start",
            listen=listen,
            source=source,
            lifetime=lifetime,
            secret=secret,
        )

    @contextmanager
    def recording(
        self, session: Session, port: int, source: receiver.Endpoint, lifetime: int
    ) -> Iterator[None]:
        """Scope a receiver to one attempt, including failed marker checks."""
        self.start(session, port, source, lifetime)
        try:
            yield
        finally:
            self.stop(session)

    def _owner(self, session: Session) -> str:
        return receiver.read_file(self.state / (session.session + ".owner"), 64).decode(
            "ascii"
        )

    def wait_marker(self, session: Session, timeout: float = 10) -> None:
        """Require a positive answer from the live UDP process within the deadline."""
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                info, _ = self._call(
                    session, "check", secret=self._owner(session), timeout=remaining
                )
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("Marker check timed out") from exc
            if (
                info.get("session") == session.session
                and info.get("state") == "running"
                and info.get("acknowledged") is True
                and time.monotonic() < deadline
            ):
                return
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        raise TimeoutError("No netconsole marker acknowledgement")

    def stop(self, session: Session) -> None:
        """Stop the owned process or confirm it already finalized."""
        info, _ = self._call(session, "stop", secret=self._owner(session))
        if info.get("session") != session.session or info.get("state") not in (
            "stopped",
            "expired",
            "full",
        ):
            raise ValueError("Unconfirmed shutdown")

    def upload(self, session: Session, key: str, data: bytes) -> None:
        """Archive a declared sidecar on the receiver without overwriting evidence."""
        if (
            key not in ("preflight", "resume", "fwtrace")
            or key not in session.artifacts
            or len(data) > receiver.MAX_BYTES
        ):
            raise ValueError("Invalid sidecar")
        self._call(
            session,
            "upload",
            payload=data,
            name=session.artifacts[key],
            digest=hashlib.sha256(data).hexdigest(),
        )

    def _fetch(self, session: Session, key: str, name: str) -> bool:
        info, data = self._call(session, "fetch", name=name)
        if info.get("absent"):
            return False
        if key == "receiver":
            status = json.loads(data)
            if (
                not isinstance(status, dict)
                or status.get("session") != session.session
                or status.get("version") != receiver.VERSION
                or status.get("state") not in ("stopped", "expired", "full")
            ):
                raise ValueError("Incorrect receiver metadata")
        receiver.store(self.state / name, data)
        return True

    def collect(self, sid: str) -> Session:
        """Finalize capture and checkpoint each verified artifact independently."""
        session = Session.load(self.state, sid)
        if not session.pending_remote:
            return session
        self.stop(session)
        failures: list[Exception] = []
        for key, name in session.artifacts.items():
            if name not in session.pending_remote:
                continue
            try:
                if not self._fetch(session, key, name):
                    continue
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                exc.add_note(f"Failed to recover {name}")
                failures.append(exc)
                continue
            session = session.record(key, "available")
            session.save(self.state)
        if failures:
            raise ExceptionGroup(
                "Remote collection incomplete; retry pending artifacts", failures
            )
        return session


def validate_state(state: Path) -> None:
    """Require an existing private local evidence directory."""
    if (
        not state.is_dir()
        or state.resolve() != state
        or state.stat().st_mode & 0o077
        or state.stat().st_uid != os.getuid()
    ):
        raise PermissionError("Private state directory required")
