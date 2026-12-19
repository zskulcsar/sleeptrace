# SPDX-License-Identifier: GPL-2.0-only
"""Linux capture boundaries. This module never requests a power transition."""

import fcntl
import logging
import os
import json
from datetime import UTC, datetime
import platform
import re
import subprocess
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from .config import Config
from .session import Session


class Linux:
    """Kernel interfaces and wired capture preparation."""

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root
        self.targets = root / "sys/kernel/config/netconsole"

    @contextmanager
    def lock(self) -> Iterator[None]:
        """Exclude concurrent changes across all local configurations."""
        fd = os.open(
            self.root / "run/sleeptrace.lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
            0o600,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def neighbour(self, cfg: Config) -> str:
        """Resolve the authenticated SSH peer from the wired neighbour table."""
        rows = json.loads(
            self.ip("neigh", "show", "to", cfg.receiver, "dev", cfg.interface)
        )
        if (
            len(rows) != 1
            or rows[0].get("dst") != cfg.receiver
            or rows[0].get("dev", cfg.interface) != cfg.interface
            or not rows[0].get("lladdr")
            or not set(rows[0].get("state", [])).intersection(
                {"REACHABLE", "PERMANENT", "STALE", "DELAY", "PROBE"}
            )
        ):
            raise ValueError("Cannot resolve the receiver on the wired link")
        return str(rows[0]["lladdr"])

    def snapshot(self, cfg: Config, session: Session, phase: str) -> bytes:
        """Snapshot generic PM controls, counters and PCI state without running probes."""

        def read(path: Path) -> str | None:
            try:
                return path.read_text().strip()
            except OSError:
                return None

        power = self.root / "sys/power"
        values = {
            name: read(power / name) for name in ("mem_sleep", "pm_test", "pm_async")
        }
        stats = {file.name: read(file) for file in (power / "suspend_stats").glob("*")}
        pci = {
            dev.name: {
                key: read(dev / key)
                for key in (
                    "class",
                    "vendor",
                    "device",
                    "power_state",
                    "power/runtime_status",
                )
            }
            for dev in (self.root / "sys/bus/pci/devices").glob("*")
        }
        return (
            json.dumps(
                dict(
                    session=session.session,
                    transition=session.transition,
                    phase=phase,
                    at=datetime.now(UTC).isoformat(),
                    kernel=read(self.root / "proc/sys/kernel/osrelease"),
                    interface=cfg.interface,
                    power=values,
                    stats=stats,
                    pci=pci,
                ),
                sort_keys=True,
            ).encode()
            + b"\n"
        )

    def ip(self, *args: str) -> str:
        """Execute iproute2 without invoking a shell."""
        if self.root != Path("/"):
            raise RuntimeError("Refuse live iproute2 with an alternate kernel tree")
        # -4 hides unaddressed interfaces from `ip addr show`.
        family = [] if args[:2] == ("addr", "show") else ["-4"]
        return subprocess.check_output(
            ["/usr/sbin/ip", "-j", *family, *args], text=True, timeout=5
        )

    def kernel_log(self) -> bytes | None:
        """Best-effort local ring-buffer snapshot after persistent I/O succeeds."""
        if self.root != Path("/"):
            return None
        try:
            return subprocess.check_output(["/usr/bin/dmesg", "--raw"], timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            logging.warning("No kernel snapshot; consult netconsole: %s", exc)
            return None

    @contextmanager
    def network(self, cfg: Config) -> Iterator[None]:
        """Verify a direct route, reversing only successful temporary additions."""
        self._wired(cfg)
        dev = cfg.interface
        source = str(cfg.source.ip)
        route = cfg.receiver + "/32"
        rows = json.loads(self.ip("addr", "show", "dev", dev))
        if len(rows) != 1:
            raise ValueError("Expected one wired interface")
        addresses = {
            f"{a['local']}/{a['prefixlen']}"
            for a in rows[0]["addr_info"]
            if a.get("family", "inet") == "inet"
        }
        up = "UP" in rows[0]["flags"]
        if str(cfg.source) not in addresses and addresses:
            raise ValueError(
                "Interface has a different address; refusing to reconfigure"
            )
        if not up and addresses:
            raise ValueError("Refusing to change link state on an addressed interface")
        if cfg.network == "existing" and (not up or not addresses):
            raise ValueError("Configured source must already be active")
        with ExitStack() as undo:
            if not up:
                self.ip("link", "set", "dev", dev, "up")
                undo.callback(self.ip, "link", "set", "dev", dev, "down")
            if not addresses:
                addr = (str(cfg.source), "dev", dev, "noprefixroute")
                self.ip("addr", "add", *addr)
                undo.callback(self.ip, "addr", "del", *addr)
            if cfg.network == "temporary" and not json.loads(
                self.ip("route", "show", "exact", route)
            ):
                spec = (route, "dev", dev, "src", source)
                self.ip("route", "add", *spec)
                undo.callback(self.ip, "route", "del", *spec)
            paths = json.loads(self.ip("route", "get", cfg.receiver))
            if (
                len(paths) != 1
                or paths[0].get("dev") != dev
                or paths[0].get("prefsrc") != source
                or "gateway" in paths[0]
                or "via" in paths[0]
            ):
                raise ValueError(
                    "Receiver must be directly reachable via the configured interface and source"
                )
            yield

    def remove_target(self, target: Path) -> None:
        """Release exactly one dynamic configfs target."""
        target.rmdir()

    @contextmanager
    def netconsole(self, cfg: Config, session: Session, mac: str) -> Iterator[None]:
        """Enable one exclusive target until the caller finishes recording."""
        if (
            not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
            or int(mac[:2], 16) & 1
            or mac == "00:00:00:00:00:00"
        ):
            raise ValueError("Expected a unicast receiver MAC")
        target = self.targets / session.session
        attrs = {
            "dev_name": cfg.interface,
            "local_ip": cfg.source.ip,
            "local_port": cfg.source_port,
            "remote_ip": cfg.receiver,
            "remote_port": cfg.receiver_port,
            "remote_mac": mac,
        }
        with ExitStack() as undo:
            target.mkdir()
            undo.callback(self.remove_target, target)
            for key, value in attrs.items():
                (target / key).write_text(f"{value}\n")
            enabled = target / "enabled"
            enabled.write_text("1\n")
            undo.callback(enabled.write_text, "0\n")
            if enabled.read_text().strip() != "1":
                raise OSError("Netconsole target failed to enable")
            # Console output may be deferred until after /dev/kmsg returns.
            printk = self.root / "proc/sys/kernel/printk"
            original = printk.read_text()
            if int(original.split()[0]) <= 5:
                printk.write_text("6\n")
                undo.callback(printk.write_text, original)
            yield

    def emit(self, session: Session) -> None:
        """Send a notice via printk while the target is enabled."""
        (self.root / "dev/kmsg").write_text("<5>" + session.marker + "\n")

    def _wired(self, cfg: Config) -> None:
        nic = self.root / "sys/class/net" / cfg.interface
        if (
            not (nic / "device").exists()
            or (nic / "type").read_text().strip() != "1"
            or (nic / "wireless").exists()
            or (nic / "phy80211").exists()
        ):
            raise ValueError("A physical wired Ethernet interface is required")

    def preflight(self, cfg: Config) -> dict[str, Any]:
        """Check the supported platform without changing power or network state."""
        release = {}
        for line in (self.root / "etc/os-release").read_text().splitlines():
            key, _, value = line.partition("=")
            release[key] = value.strip('"')
        if (
            platform.machine() != "x86_64"
            or release.get("ID") != "ubuntu"
            or release.get("VERSION_ID") != "24.04"
        ):
            raise ValueError("Expected Ubuntu 24.04 on x86-64")
        modes = (self.root / "sys/power/mem_sleep").read_text().strip()
        tests = (self.root / "sys/power/pm_test").read_text().split()
        if "[s2idle]" not in modes.split() or "[none]" not in tests:
            raise ValueError("Select s2idle and disable PM tests before capture")
        self._wired(cfg)
        if not self.targets.is_dir() or not (self.root / "dev/kmsg").exists():
            raise ValueError(
                "Require /dev/kmsg and dynamic netconsole in mounted configfs; check the netconsole module"
            )
        return {
            "kernel": (self.root / "proc/sys/kernel/osrelease").read_text().strip(),
            "sleep_modes": modes,
            "pstore_visible": (self.root / "sys/fs/pstore").is_dir(),
            "interface": cfg.interface,
            "network": cfg.network,
            "netconsole": "configfs",
        }
