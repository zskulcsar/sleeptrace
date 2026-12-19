# SPDX-License-Identifier: GPL-2.0-only
"""Non-suspending capture and recovery operations."""

from .config import Config
from .linux import Linux
from .pstore import archive
from .remote import validate_state
from .session import Session, Evidence


def check(cfg: Config, system: Linux) -> Session:
    """Verify the kernel-to-receiver path and collect both diagnostic snapshots."""
    with system.lock():
        system.preflight(cfg)
        remote = cfg.remote()
        session = Session(
            transition="check", evidence=Evidence(pstore="disabled", kernel="missing")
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
        session = Session.load(cfg.state_dir, sid)
        try:
            session = archive(cfg, system.root, session)
        finally:
            if session.pending_remote:
                remote = cfg.remote()
                with system.network(cfg):
                    session = remote.collect(sid)
        return session
