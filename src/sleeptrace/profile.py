# SPDX-License-Identifier: GPL-2.0-only
"""Explicitly selected, trusted hardware profiles."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
import json
import logging
from pathlib import Path
from typing import Any

from .config import Config
from .linux import Linux
from .session import Session


class Profile:
    """One instance per operation, scoped to the capture system's filesystem."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def profile_detect(self) -> bool:
        """Confirm hardware identity without changing it. Explicit profiles must opt in."""
        return False

    def profile_preflight(self) -> None:
        """Reject incompatible prerequisites before making changes."""

    def profile_arm(self, session: Session) -> None:
        """Start instrumentation after marker acknowledgement."""

    def profile_before_suspend(self, session: Session) -> None:
        """Prepare reversible state immediately before delegation."""

    def profile_after_resume(self, session: Session, status: int) -> None:
        """Observe a returned delegate, including a nonzero status."""

    def profile_collect(self, session: Session) -> dict[str, object]:
        """Return JSON diagnostics for the resume snapshot."""
        return {}

    def profile_disarm(self) -> None:
        """Stop owned instrumentation, including a partial arm, idempotently."""

    def profile_cleanup(self) -> None:
        """Restore other owned state, tolerating repeated or partial cleanup."""


PROFILES: dict[str, type[Profile]] = {}


def _select(name: str | None, root: Path) -> Profile:
    """Resolve only reviewed implementations, never import from configuration."""
    if name is None:
        return Profile(root)
    if name not in PROFILES:
        raise ValueError(f"Hardware profile unavailable: {name}")
    profile = PROFILES[name](root)
    if profile.profile_detect() is not True:
        raise ValueError(f"Hardware profile mismatch: {name}")
    profile.profile_preflight()
    return profile


def preflight(cfg: Config, system: Linux) -> tuple[dict[str, Any], Profile]:
    """Gate all capture entry points on platform and profile compatibility."""
    report = system.preflight(cfg)
    profile = _select(cfg.profile, system.root)
    report["profile"] = cfg.profile
    return report, profile


class ProfileRun:
    """Keep profile failures separate from the delegate result and generic evidence."""

    def __init__(self, profile: Profile, session: Session) -> None:
        self.profile = profile
        self.session = session
        self.errors: list[Exception] = []
        self.snapshot: dict[str, object] = {}

    def _failed(self, phase: str, exc: Exception) -> None:
        logging.warning(
            "%s: %s failed; verify profile state: %s", self.session.session, phase, exc
        )
        self.errors.append(exc)
        self.snapshot.setdefault("profile_error", phase)

    def _restore(self, phase: str, hook: Callable[[], None]) -> None:
        for _ in range(2):
            try:
                hook()
                return
            except Exception as exc:
                self._failed(phase, exc)

    @contextmanager
    def armed(self) -> Iterator[None]:
        """Register both undo paths before the first possible partial mutation."""
        with ExitStack() as undo:
            undo.callback(
                self._restore, "profile_cleanup", self.profile.profile_cleanup
            )
            undo.callback(self._restore, "profile_disarm", self.profile.profile_disarm)
            self.profile.profile_arm(self.session)
            self.profile.profile_before_suspend(self.session)
            yield

    def returned(self, status: int) -> None:
        """Detach diagnostics from mutable profile state before disarming."""
        phase = "profile_after_resume"
        try:
            self.profile.profile_after_resume(self.session, status)
            phase = "profile_collect"
            data = self.profile.profile_collect(self.session)
            if data:
                self.snapshot["profile_data"] = json.loads(
                    json.dumps(data, allow_nan=False)
                )
        except Exception as exc:
            self._failed(phase, exc)
