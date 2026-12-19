# SPDX-License-Identifier: GPL-2.0-only
"""Associate marked pstore incidents without removing or changing originals."""

import re
from pathlib import Path

from .config import Config
from .receiver import MAX_BYTES, read_file, store
from .session import Session

_MARKER = re.compile(
    rb"(?:^|[ >\]])sleeptrace session=(st-[0-9a-f]{32})\r?$", re.MULTILINE
)


def _incident(item: Path, sid: str) -> dict[Path, bytes]:
    # A systemd incident directory can contain many fragments. Flat records
    # have no trustworthy grouping, so require a marker on each one.
    files = item.rglob("*") if item.is_dir() else iter([item])
    records: dict[Path, bytes] = {}
    ids: set[bytes] = set()
    remaining = MAX_BYTES
    for path in files:
        if path.is_symlink():
            raise ValueError("Symlink in pstore incident")
        if path.is_dir():
            continue
        data = read_file(path, remaining)
        remaining -= len(data)
        records[path.relative_to(item.parent)] = data
        ids.update(_MARKER.findall(data))
    return records if ids == {sid.encode()} else {}


def archive(cfg: Config, root: Path, session: Session) -> Session:
    """Checkpoint only unambiguous incident copies verified byte for byte."""
    if not cfg.pstore or session.evidence.pstore != "pending":
        return session
    destination = cfg.state_dir / session.artifacts["pstore"]
    found = False
    for name, source in [
        ("archive", root / "var/lib/systemd/pstore"),
        ("live", root / "sys/fs/pstore"),
    ]:
        if not source.is_dir():
            continue
        if source.resolve() != source:
            raise ValueError("Unexpected pstore source link")
        for item in source.iterdir():
            if item.is_symlink():
                continue
            for relative, data in _incident(item, session.session).items():
                path = destination / name / relative
                if path.parent.resolve() != path.parent:
                    raise ValueError("Unexpected pstore destination link")
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                store(path, data)
                if read_file(path) != data:
                    raise OSError("Pstore verification failed")
                found = True
    if found:
        session = session.record("pstore", "available")
        session.save(cfg.state_dir)
    return session
