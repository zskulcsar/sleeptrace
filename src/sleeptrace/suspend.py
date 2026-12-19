# SPDX-License-Identifier: GPL-2.0-only
"""Capture around a single suspend request supplied by systemd."""

import json
import subprocess
from collections.abc import Callable
from dataclasses import replace

from .config import Config
from .linux import Linux
from .profile import ProfileRun, preflight
from .receiver import read_file, store
from .session import Evidence, Session


def _after_return(cfg: Config, system: Linux, session: Session, status: int) -> Session:
    """Persist the known result before starting any additional external tools."""
    session = replace(
        session, outcome="resumed" if status == 0 else "aborted", recovery="same_boot"
    )
    if session.evidence.pstore == "pending":
        session = session.record("pstore", "missing")
    session.save(cfg.state_dir)
    kernel = system.kernel_log()
    if kernel is not None:
        store(cfg.state_dir / session.artifacts["kernel"], kernel)
    session = session.record("kernel", "available" if kernel is not None else "missing")
    session.save(cfg.state_dir)
    return session


def cycle(cfg: Config, system: Linux, delegate: Callable[[Session], int]) -> Session:
    """Hold all capture resources across the caller's single sleep operation."""
    with system.lock():
        _, profile = preflight(cfg, system)
        remote = cfg.remote()
        session = Session(
            profile=cfg.profile,
            evidence=Evidence(pstore="pending" if cfg.pstore else "disabled"),
        )
        session.save(cfg.state_dir)
        sid = session.session
        run = ProfileRun(profile, session)
        entered = False
        try:
            with system.network(cfg):
                with remote.recording(
                    session,
                    cfg.receiver_port,
                    (str(cfg.source.ip), cfg.source_port),
                    cfg.receiver_lifetime,
                ):
                    remote.upload(
                        session, "preflight", system.snapshot(cfg, session, "preflight")
                    )
                    with system.netconsole(cfg, session, system.neighbour(cfg)):
                        system.emit(session)
                        remote.wait_marker(session, cfg.marker_timeout)
                        with run.armed():
                            store(
                                cfg.state_dir / (sid + ".boot"),
                                (
                                    system.root / "proc/sys/kernel/random/boot_id"
                                ).read_bytes(),
                            )
                            entered = True
                            status = delegate(session)
                            run.returned(status)
                    session = _after_return(cfg, system, session, status)
                    snapshot = json.loads(system.snapshot(cfg, session, "resume"))
                    snapshot.update(run.snapshot)
                    ram = system.root / "run/sleeptrace" / (sid + ".ram.log")
                    if ram.exists():
                        snapshot["early_resume"] = (
                            read_file(ram, 65536).decode(errors="replace").splitlines()
                        )
                    snapshot["delegate_status"] = status
                    data = json.dumps(snapshot, sort_keys=True).encode() + b"\n"
                    store(cfg.state_dir / session.artifacts["resume"], data)
                    session = session.record("resume", "available")
                    session.save(cfg.state_dir)
                    remote.upload(session, "resume", data)
                session = remote.collect(sid)
                if not session.pending_remote:
                    (cfg.state_dir / (sid + ".boot")).unlink()
        except Exception:
            if not entered:
                replace(session, outcome="aborted").save(cfg.state_dir)
            raise
        if status:
            raise subprocess.CalledProcessError(status, "systemd-sleep suspend")
        if run.errors:
            raise run.errors[0]
        return session
