# SPDX-License-Identifier: GPL-2.0-only
"""Standalone Linux netconsole receiver, also staged over SSH without a package."""

import hashlib
import json
import os
import re
import select
import socket
import struct
import stat
import sys
import time
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

VERSION = 1
MAX_BYTES = 64 * 1024 * 1024
Endpoint = tuple[str, int]
Metadata = dict[str, Any]


def endpoint(address: str, port: int) -> Endpoint:
    """Validate an explicit unicast IPv4 endpoint, including loopback for tests."""
    ip = IPv4Address(address)
    if str(ip) != address or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValueError("Expected a unicast IPv4 address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    return address, port


def _publish(path: Path, status: Metadata) -> None:
    with NamedTemporaryFile(dir=path.parent, delete_on_close=False) as tmp:
        tmp.write(json.dumps(status, sort_keys=True).encode() + b"\n")
        tmp.flush()
        os.fsync(tmp.fileno())
        os.replace(tmp.name, path)


def _identity() -> Metadata:
    exe = Path("/proc/self/exe").stat()
    # Field 22 follows a parenthesized comm that can itself contain spaces.
    ticks = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
    return dict(
        pid=os.getpid(), start_ticks=int(ticks), executable=[exe.st_dev, exe.st_ino]
    )


def _address(sid: str) -> str:
    if not re.fullmatch(r"st-[a-f0-9]{32}", sid):
        raise ValueError("Invalid session")
    return "\0sleeptrace-" + sid


def control(root: Path, sid: str, secret: str, action: str) -> Metadata:
    """Ask the original process to report or stop itself, never signal a PID."""
    address = _address(sid)
    status: Metadata = json.loads(read_file(root / (sid + ".json"), 4096))
    if status["session"] != sid or status["version"] != VERSION:
        raise PermissionError("Mismatched session")
    if status["state"] in ("expired", "stopped", "full") and action == "stop":
        return status
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(3)
        client.connect(address)
        pid, uid, _ = struct.unpack(
            "3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if pid != status["pid"] or uid != os.getuid():
            raise PermissionError("Wrong receiver process")
        client.sendall(json.dumps([action, secret, status]).encode())
        reply = client.recv(4096)
        if not reply:
            raise PermissionError("Receiver refused request")
        result: Metadata = json.loads(reply)
        if action == "stop":
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                final: Metadata = json.loads(read_file(root / (sid + ".json"), 4096))
                if final == result:
                    return final
                time.sleep(0.01)
            raise TimeoutError("Receiver did not finalize")
        return result


def _request(server: socket.socket, secret: str, status: Metadata) -> bool:
    peer, _ = server.accept()
    with peer:
        peer.settimeout(0.1)
        try:
            action, supplied, saved = json.loads(peer.recv(4096))
            if supplied != secret or not isinstance(saved, dict):
                return False
            identity = _identity() | {"session": status["session"]}
            if any(saved.get(k) != v for k, v in identity.items()):
                return False
            if action == "stop":
                peer.sendall(json.dumps(status | {"state": "stopped"}).encode())
                return True
            if action == "check":
                peer.sendall(json.dumps(status).encode())
        except (OSError, TypeError, ValueError, RecursionError):
            pass  # Invalid local requests must not terminate capture.
    return False


def launch(
    root: Path, sid: str, listen: Endpoint, source: Endpoint, lifetime: int, secret: str
) -> None:
    """Detach from SSH and wait for successful bind and metadata publication."""
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(reader)
            os.setsid()
            if os.fork():
                os._exit(0)
            with open(os.devnull, "r+b") as null:
                for fd in range(3):
                    os.dup2(null.fileno(), fd)
            capture(root, sid, listen, source, lifetime, secret, writer)
        finally:
            os._exit(0)
    os.close(writer)
    os.waitpid(pid, 0)
    with os.fdopen(reader, "rb") as pipe:
        if not select.select([reader], [], [], 5)[0] or pipe.read(1) != b"1":
            raise OSError("Receiver failed to start")


def capture(
    root: Path,
    sid: str,
    listen: Endpoint,
    source: Endpoint,
    lifetime: int,
    secret: str,
    ready: int | None = None,
) -> None:
    """Write timestamped JSON lines for one bounded capture attempt."""
    if not re.fullmatch(r"st-[a-f0-9]{32}", sid) or not re.fullmatch(
        "[a-f0-9]{64}", secret
    ):
        raise ValueError("Invalid receiver identity")
    if type(lifetime) is not int or not 1 <= lifetime <= 86400:
        raise ValueError("Lifetime must be 1..86400 seconds")
    source = endpoint(*source)
    listen = endpoint(*listen)
    meta = root / (sid + ".json")
    if meta.exists():
        raise FileExistsError(meta)
    marker = re.compile(
        rb"(?:<[0-7]>)?(?:\[ *[0-9]+\.[0-9]+\] )?sleeptrace session="
        + sid.encode()
        + rb"\r?\n?"
    )
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server,
    ):
        server.bind(_address(sid))
        server.listen(4)
        udp.bind(listen)
        fd = os.open(root / (sid + ".log"), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb", buffering=0) as log:
            status = dict(
                _identity(),
                version=VERSION,
                session=sid,
                listen=listen,
                source=source,
                lifetime=lifetime,
                started_at=datetime.now(UTC).isoformat(),
                acknowledged=False,
                state="running",
            )
            _publish(meta, status)
            if ready is not None:
                os.write(ready, b"1")
                os.close(ready)
            deadline = time.monotonic() + lifetime
            while (remaining := deadline - time.monotonic()) > 0:
                readable, _, _ = select.select([udp, server], [], [], remaining)
                if server in readable and _request(server, secret, status):
                    status["state"] = "stopped"
                    break
                if udp not in readable:
                    continue
                packet, sender = udp.recvfrom(65535)
                if sender != source:
                    continue
                record = {
                    "received_at": datetime.now(UTC).isoformat(),
                    "message": packet.decode("utf-8", "replace"),
                }
                line = json.dumps(record).encode() + b"\n"
                if log.tell() + len(line) > MAX_BYTES:
                    status["state"] = "full"
                    break
                if log.write(line) != len(line):
                    raise OSError("Short log write")
                if not status["acknowledged"] and marker.fullmatch(packet):
                    os.fsync(fd)
                    status["acknowledged"] = True
                    _publish(meta, status)
            os.fsync(fd)
    if status["state"] == "running":
        status["state"] = "expired"
    _publish(meta, status)


def read_file(path: Path, limit: int = MAX_BYTES) -> bytes:
    """Read only bounded regular files without following final symlinks."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Invalid artifact")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("Artifact changed during transfer")
        return data


def store(path: Path, data: bytes) -> None:
    """Publish a private file without replacing prior evidence on retry."""
    with NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            if read_file(path) != data:
                raise
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _dispatch(request: Metadata) -> tuple[Metadata, bytes]:
    sid = request["session"]
    _address(sid)
    root = Path(request["directory"])
    if (
        not root.is_absolute()
        or root.resolve() != root
        or not root.is_dir()
        or root.stat().st_mode & 0o077
        or root.stat().st_uid != os.getuid()
    ):
        raise PermissionError("Expected a private receiver directory")
    action = request["action"]
    if action == "start":
        launch(
            root,
            sid,
            request["listen"],
            request["source"],
            request["lifetime"],
            request["secret"],
        )
        return {}, b""
    if action in ("stop", "check"):
        return control(root, sid, request["secret"], action), b""
    name = request["name"]
    suffixes = (".preflight.log", ".resume.log", ".fwtrace.log")
    if action == "upload" and name in {sid + s for s in suffixes}:
        payload = sys.stdin.buffer.read(MAX_BYTES + 1)
        if (
            len(payload) > MAX_BYTES
            or hashlib.sha256(payload).hexdigest() != request["digest"]
        ):
            raise ValueError("Invalid upload")
        store(root / name, payload)
        return {}, b""
    if action == "fetch" and name in {sid + s for s in (*suffixes, ".log", ".json")}:
        try:
            return {}, read_file(root / name)
        except FileNotFoundError:
            return {"absent": True}, b""
    raise ValueError("Unsupported request")


def serve() -> None:
    """Handle one framed request from the authenticated SSH client."""
    request = json.loads(sys.stdin.buffer.readline(8192))
    if request["version"] != VERSION:
        raise ValueError("Incompatible receiver version")
    info, body = _dispatch(request)
    header = dict(
        version=VERSION,
        session=request["session"],
        action=request["action"],
        info=info,
        digest=hashlib.sha256(body).hexdigest(),
    )
    sys.stdout.buffer.write(json.dumps(header).encode() + b"\n")
    sys.stdout.buffer.write(body)
