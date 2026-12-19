# SPDX-License-Identifier: GPL-2.0-only
"""Data-only configuration for privileged, wired capture."""

import os
import re
import stat
from dataclasses import dataclass, fields
from ipaddress import IPv4Interface, IPv4Address
from pathlib import Path
from typing import Self

from .receiver import endpoint
from .remote import Remote
from .session import PROFILE_IDS


def _path(value: str) -> Path:
    path = Path(value)
    if (
        not re.fullmatch(r"/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*", value)
        or ".." in path.parts
        or str(path) != value
    ):
        raise ValueError("Expected canonical absolute path")
    return path


def _number(text: str, maximum: int) -> int:
    if not re.fullmatch("[1-9][0-9]{0,4}", text) or int(text) > maximum:
        raise ValueError(f"Expected an integer in 1..{maximum}")
    return int(text)


@dataclass(frozen=True, kw_only=True)
class Config:
    """All operator choices for one capture path."""

    interface: str
    source: IPv4Interface
    receiver: str
    source_port: int
    receiver_port: int
    ssh_user: str
    ssh_port: int
    ssh_key: Path
    known_hosts: Path
    remote_dir: Path
    state_dir: Path
    network: str
    receiver_lifetime: int
    marker_timeout: int
    pstore: bool
    profile: str | None = None

    @classmethod
    def load(cls, path: Path) -> Self:
        """Read a root-owned regular file without following symlinks."""
        if path.resolve() != path.absolute():
            raise PermissionError("Use a direct configuration path")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o022
            ):
                raise PermissionError(
                    "Configuration must be root-owned and not writable by group or others"
                )
            return cls.parse(stream.read(8193).decode("ascii"))

    @classmethod
    def parse(cls, text: str) -> Self:
        """Validate literal key=value lines without interpolation or defaults."""
        if len(text) > 8192 or not text.isascii():
            raise ValueError("Expected at most 8192 ASCII bytes")
        values: dict[str, str] = {}
        keys = {f.name for f in fields(cls)}
        for i, line in enumerate(text.split("\n"), 1):
            if not line or line.startswith("#"):
                continue
            key, _, value = line.partition("=")
            if not value or key not in keys or key in values:
                raise ValueError(f"Invalid or duplicate setting at line {i}")
            values[key] = value
        keys.remove("profile")
        if "profile" in values and values["profile"] not in PROFILE_IDS:
            raise ValueError("Unknown hardware profile")
        if keys - values.keys():
            raise ValueError(
                "Missing settings: " + ", ".join(sorted(keys - values.keys()))
            )
        if not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", values["interface"]):
            raise ValueError("Invalid interface")
        if (
            not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", values["ssh_user"])
            or values["ssh_user"] == "root"
        ):
            raise ValueError("Expected a dedicated receiver account")
        source = IPv4Interface(values["source"])
        host = IPv4Address(values["receiver"])
        if (
            str(source) != values["source"]
            or host == source.ip
            or host not in source.network
        ):
            raise ValueError(
                "Use distinct IPv4 hosts on the same subnet and a canonical source CIDR"
            )
        for ip in (host, source.ip):
            endpoint(str(ip), 1)
            if ip.is_loopback or (
                source.network.prefixlen < 31
                and ip
                in (source.network.network_address, source.network.broadcast_address)
            ):
                raise ValueError("Expected wired IPv4 host addresses")
        if values["network"] not in ("existing", "temporary") or values[
            "pstore"
        ] not in ("true", "false"):
            raise ValueError("Invalid network or pstore policy")
        lifetime = _number(values["receiver_lifetime"], 86400)
        return cls(
            profile=values.get("profile"),
            interface=values["interface"],
            source=source,
            receiver=str(host),
            source_port=_number(values["source_port"], 65535),
            receiver_port=_number(values["receiver_port"], 65535),
            ssh_user=values["ssh_user"],
            ssh_port=_number(values["ssh_port"], 65535),
            ssh_key=_path(values["ssh_key"]),
            known_hosts=_path(values["known_hosts"]),
            remote_dir=_path(values["remote_dir"]),
            state_dir=_path(values["state_dir"]),
            network=values["network"],
            receiver_lifetime=lifetime,
            marker_timeout=_number(values["marker_timeout"], min(60, lifetime)),
            pstore=values["pstore"] == "true",
        )

    def remote(self) -> Remote:
        """Check credentials and construct the pinned transport."""
        return Remote(
            host=self.receiver,
            user=self.ssh_user,
            port=self.ssh_port,
            key=self.ssh_key,
            known_hosts=self.known_hosts,
            directory=self.remote_dir,
            state=self.state_dir,
        )
