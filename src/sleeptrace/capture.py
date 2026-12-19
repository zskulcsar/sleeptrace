# SPDX-License-Identifier: GPL-2.0-only
"""Non-suspending capture and recovery operations."""

import subprocess
from dataclasses import replace

from .config import Config
from .linux import Linux
from .pstore import archive
from .profile import preflight
from .receiver import read_file
from .remote import validate_state
from .session import Session, Evidence


def check(cfg: Config, system: Linux) -> Session:
    """Verify the kernel-to-receiver path and collect both diagnostic snapshots."""
    with system.lock():
        preflight(cfg, system)
        remote = cfg.remote()
        session = Session(
            profile=cfg.profile,
            transition="check",
            evidence=Evidence(pstore="disabled", kernel="missing"),
        )
        source = (str(cfg.source.ip), cfg.source_port)
        with system.network(cfg):
            with remote.recording(
                session, cfg.receiver_port, source, cfg.receiver_lifetime
            ):
                remote.upload(
                    session, "preflight", system.snapshot(cfg, session, "preflight")
                )
                with system.netconsole(cfg, session, system.neighbour(cfg)):
                    system.emit(session)
                    remote.wait_marker(session, cfg.marker_timeout)
                remote.upload(
                    session, "resume", system.snapshot(cfg, session, "post-check")
                )
            result = remote.collect(session.session)
            if result.pending_remote:
                raise OSError(
                    "Missing check artifacts: " + ", ".join(result.pending_remote)
                )
            return result


def recover(cfg: Config, system: Linux, sid: str) -> Session:
    """Try both channels even when one source is inaccessible."""
    with system.lock():
        validate_state(cfg.state_dir)
        return _recover(cfg, system, Session.load(cfg.state_dir, sid))


def _recover(cfg: Config, system: Linux, session: Session) -> Session:
    try:
        session = archive(cfg, system.root, session)
    finally:
        if session.pending_remote:
            remote = cfg.remote()
            with system.network(cfg):
                session = remote.collect(session.session)
    return session


def recover_pending(cfg: Config, system: Linux) -> list[Session]:
    """Retry interrupted suspend checkpoints independently, never inferring failure."""
    validate_state(cfg.state_dir)
    current = (system.root / "proc/sys/kernel/random/boot_id").read_bytes()
    failures: list[Exception] = []
    results: list[Session] = []
    for checkpoint in sorted(cfg.state_dir.glob("st-*.boot")):
        try:
            with system.lock():
                session = Session.load(cfg.state_dir, checkpoint.stem)
                if (
                    session.transition != "s2idle"
                    or read_file(checkpoint, 128) == current
                ):
                    continue
                if session.recovery == "unknown":
                    session = replace(session, recovery="reboot")
                if session.evidence.kernel == "pending":
                    session = session.record("kernel", "missing")
                session.save(cfg.state_dir)
                session = _recover(cfg, system, session)
                if not session.pending_remote and session.evidence.pstore != "pending":
                    checkpoint.unlink()
                results.append(session)
        except (OSError, ValueError, subprocess.SubprocessError, ExceptionGroup) as exc:
            exc.add_note(f"Pending session {checkpoint.stem}")
            failures.append(exc)
    if failures:
        raise ExceptionGroup("Incomplete boot recovery", failures)
    return results
