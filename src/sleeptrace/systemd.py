# SPDX-License-Identifier: GPL-2.0-only
"""Private entry point for systemd-suspend.service only."""

import hashlib
import os
from pathlib import Path
import stat
import subprocess

from .config import Config
from .linux import Linux
from .session import Session
from .suspend import cycle


def require_unit() -> None:
    """Restrict the live adapter to a direct system-manager invocation."""
    if (
        os.geteuid() != 0
        or os.getppid() != 1
        or not os.environ.get("INVOCATION_ID")
        or "0::/system.slice/systemd-suspend.service"
        not in Path("/proc/self/cgroup").read_text().splitlines()
    ):
        raise PermissionError("Only systemd-suspend.service can invoke this adapter")


def bridge(root: Path, fd: int, helper: Path, report: Path, sid: str) -> int:
    """Run the preloaded diagnostic script with the already pinned executable."""
    script = helper.read_text()
    with report.open("xb") as output:
        return subprocess.run(
            [
                "/bin/bash",
                "--noprofile",
                "--norc",
                "-c",
                script,
                "sleeptrace",
                str(fd),
                sid,
            ],
            cwd=root,
            pass_fds=(fd,),
            stdout=output,
            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
        ).returncode


def verify_package_file(fd: int, manifest: str) -> None:
    """Compare the pinned file to dpkg's installed-file checksum record."""
    names = {"lib/systemd/systemd-sleep", "usr/lib/systemd/systemd-sleep"}
    checksums = [
        parts[0]
        for line in manifest.splitlines()
        if len(parts := line.split()) == 2 and parts[1] in names
    ]
    # Use dpkg's existing checksum format for local file consistency.
    digest = hashlib.md5(usedforsecurity=False)
    offset = 0
    while block := os.pread(fd, 65536, offset):
        digest.update(block)
        offset += len(block)
    if checksums != [digest.hexdigest()]:
        raise PermissionError("Delegate does not match the installed systemd package")


def _run() -> None:
    require_unit()
    cfg = Config.load(Path("/etc/sleeptrace/capture.conf"))
    runtime = Path("/run/sleeptrace")
    if (
        runtime.resolve() != runtime
        or runtime.stat().st_uid != 0
        or runtime.stat().st_mode & 0o077
        or subprocess.check_output(
            ["/usr/bin/findmnt", "-n", "-o", "FSTYPE", "--target", str(runtime)],
            text=True,
        ).strip()
        != "tmpfs"
    ):
        raise PermissionError("Require a root-private tmpfs runtime directory")
    binary = Path("/usr/lib/systemd/systemd-sleep")
    manifest = subprocess.check_output(
        ["/usr/bin/dpkg-query", "--control-show", "systemd", "md5sums"], text=True
    )
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            binary.resolve() != binary
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or not info.st_mode & stat.S_IXUSR
            or os.pread(fd, 4, 0) != b"\x7fELF"
        ):
            raise PermissionError("Unsafe systemd-sleep executable")
        verify_package_file(fd, manifest)

        def delegate(session: Session) -> int:
            return bridge(
                Path("/"),
                fd,
                Path(__file__).with_name("resume.sh"),
                runtime / (session.session + ".ram.log"),
                session.session,
            )

        cycle(cfg, Linux(), delegate)
    finally:
        os.close(fd)


if __name__ == "__main__":
    _run()
