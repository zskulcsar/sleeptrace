# SPDX-License-Identifier: GPL-2.0-only
"""Versioned capture manifests independent of transport and system power APIs."""

import fcntl
import json
import os
import re
import secrets
import stat
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Self

_REMOTE = {
    "receiver": ".json",
    "netconsole": ".log",
    "preflight": ".preflight.log",
    "resume": ".resume.log",
    "fwtrace": ".fwtrace.log",
}


PROFILE_IDS = ("lenovo-yoga-14akp10",)


def _filename(session: str) -> str:
    if not isinstance(session, str) or not re.fullmatch(r"st-[0-9a-f]{32}", session):
        raise ValueError("Invalid session ID")
    return f"{session}.manifest.json"


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


@dataclass(frozen=True, kw_only=True)
class Evidence:
    """Collection state for each remote and local evidence source."""

    receiver: str = "pending"
    netconsole: str = "pending"
    preflight: str = "pending"
    resume: str = "pending"
    fwtrace: str = "disabled"
    kernel: str = "pending"
    pstore: str = "pending"

    def __post_init__(self) -> None:
        for name, state in asdict(self).items():
            if name in ("fwtrace", "pstore") and state == "disabled":
                continue
            if state not in ("pending", "available", "missing"):
                raise ValueError(f"Invalid state for {name}")


@dataclass(frozen=True, kw_only=True)
class Session:
    """One capture attempt and its evidence inventory."""

    session: str = field(default_factory=lambda: "st-" + secrets.token_hex(16))
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    schema_version: int = 1
    transition: str = "s2idle"
    profile: str | None = None
    mitigation: str = "disabled"
    outcome: str = "unknown"
    recovery: str = "unknown"
    evidence: Evidence = field(default_factory=Evidence)

    def __post_init__(self) -> None:
        if self.outcome not in (
            "unknown",
            "aborted",
            "resumed",
            "failed_resume",
        ) or self.recovery not in ("unknown", "same_boot", "reboot"):
            raise ValueError("Invalid outcome or recovery")
        if not isinstance(self.evidence, Evidence) or (
            self.profile is None and self.evidence.fwtrace != "disabled"
        ):
            raise ValueError("Invalid evidence for profile")
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("Unsupported schema version")
        _filename(self.session)
        if (
            not isinstance(self.created_at, str)
            or not self.created_at.endswith("+00:00")
            or datetime.fromisoformat(self.created_at).isoformat() != self.created_at
        ):
            raise ValueError("Expected canonical UTC timestamp")
        if self.transition not in ("s2idle", "check") or self.profile not in (
            None,
            *PROFILE_IDS,
        ):
            raise ValueError("Unsupported transition or profile")
        if self.mitigation != "disabled" and (
            not self.profile or self.mitigation not in ("runtime", "boot")
        ):
            raise ValueError("Invalid mitigation policy")

    @property
    def marker(self) -> str:
        """Return the kernel marker expected for this attempt."""
        return f"sleeptrace session={self.session}"

    @property
    def artifacts(self) -> dict[str, str]:
        """Map enabled sources to basenames (pstore is a directory)."""
        suffixes = _REMOTE | {"kernel": ".kernel.log", "pstore": ".pstore"}
        return {
            key: self.session + suffix
            for key, suffix in suffixes.items()
            if getattr(self.evidence, key) != "disabled"
        }

    @property
    def pending_remote(self) -> tuple[str, ...]:
        """Return remote basenames in collection order."""
        return tuple(
            name
            for key, name in self.artifacts.items()
            if key in _REMOTE and getattr(self.evidence, key) == "pending"
        )

    def record(self, artifact: str, result: str) -> Self:
        """Resolve one pending item without changing other sources."""
        current = asdict(self.evidence).get(artifact)
        if result not in ("available", "missing") or current not in ("pending", result):
            raise ValueError("Invalid evidence transition")
        return replace(self, evidence=replace(self.evidence, **{artifact: result}))

    def dumps(self) -> str:
        """Encode one newline-terminated JSON document."""
        return json.dumps(asdict(self), sort_keys=True, indent=2) + "\n"

    @classmethod
    def loads(cls, text: str) -> Self:
        """Decode a session manifest."""
        if len(text) > 8192:
            raise ValueError("Oversized manifest")
        try:
            data = json.loads(text, object_pairs_hook=_unique)
        except RecursionError as exc:
            raise ValueError("Excessive nesting") from exc
        if not isinstance(data, dict) or data.keys() != {f.name for f in fields(cls)}:
            raise ValueError("Unexpected manifest fields")
        evidence = data["evidence"]
        if not isinstance(evidence, dict) or evidence.keys() != {
            f.name for f in fields(Evidence)
        }:
            raise ValueError("Unexpected evidence fields")
        data["evidence"] = Evidence(**evidence)
        return cls(**data)

    @classmethod
    def load(cls, root: Path, session: str) -> Self:
        """Read a bounded, ID-matched manifest from a trusted directory."""
        fd = os.open(
            root / _filename(session), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Expected regular manifest file")
            manifest = cls.loads(stream.read(8193).decode("utf-8"))
        if manifest.session != session:
            raise ValueError("Manifest session mismatch")
        return manifest

    def _check_update(self, old: Self) -> None:
        if (
            replace(
                old,
                evidence=self.evidence,
                outcome=self.outcome,
                recovery=self.recovery,
            )
            != self
        ):
            raise ValueError("Cannot change capture identity or policy")
        if old.outcome not in ("unknown", self.outcome) or old.recovery not in (
            "unknown",
            self.recovery,
        ):
            raise ValueError("Conflicting outcome or recovery")
        for name, before in asdict(old.evidence).items():
            after = getattr(self.evidence, name)
            if before != after and (before != "pending" or after == "disabled"):
                raise ValueError("Conflicting evidence update; reload the manifest")

    def save(self, root: Path) -> Path:
        """Atomically checkpoint in an existing private state directory."""
        path = root / _filename(self.session)
        directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            try:
                previous = self.load(root, self.session)
            except FileNotFoundError:
                pass  # First checkpoint.
            else:
                self._check_update(previous)
            with NamedTemporaryFile(dir=root, delete_on_close=False) as tmp:
                tmp.write(self.dumps().encode("utf-8"))
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp.close()
                os.replace(tmp.name, path)
                os.fsync(directory)
        finally:
            os.close(directory)
        return path
