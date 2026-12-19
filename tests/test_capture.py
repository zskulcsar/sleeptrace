# SPDX-License-Identifier: GPL-2.0-only
"""Generic capture using synthetic system boundaries only."""

import os
import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from sleeptrace.config import Config

EXAMPLE = (
    Path(__file__).resolve().parents[1] / "config/capture.conf.example"
).read_text()


class CaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_linux_001_config(self) -> None:
        self.assertEqual(Config.parse(EXAMPLE).source.ip.compressed, "192.0.2.10")
        for old, new in [
            ("source=", "bad="),
            ("enp1s0", "$(id)"),
            ("enp1s0", "../x"),
            ("6665", "065"),
            ("6666", "65536"),
            ("192.0.2.20", "192.0.3.20"),
            ("192.0.2.20", "192.0.2.255"),
            ("/24", "/255.255.255.0"),
            ("true", "yes"),
            ("existing", "route"),
            ("/etc/", "/etc/../"),
            ("capture", "${USER}"),
            ("ssh_port=22", "ssh_port=22\nssh_port=23"),
        ]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                Config.parse(EXAMPLE.replace(old, new))

    def test_linux_002_permissions(self) -> None:
        path = self.root / "config"
        path.write_text(EXAMPLE)
        path.chmod(0o666)
        with self.assertRaises(PermissionError):
            Config.load(path)
        path.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            Config.load(link)
        if os.getuid() != 0:
            with self.assertRaises(PermissionError):
                Config.load(path)
        else:
            self.assertEqual(Config.load(path), Config.parse(EXAMPLE))

    def fixture(self) -> Config:
        cfg = replace(
            Config.parse(EXAMPLE),
            state_dir=self.root,
            ssh_key=self.root / "key",
            known_hosts=self.root / "hosts",
        )
        for file, value in {
            "etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n',
            "sys/power/mem_sleep": "[s2idle] deep",
            "sys/power/pm_test": "[none] devices",
            "sys/class/net/enp1s0/type": "1",
            "dev/kmsg": "",
            "proc/sys/kernel/printk": "4 4 1 7",
            "proc/sys/kernel/osrelease": "6.8.0",
            "proc/sys/kernel/random/boot_id": "synthetic",
            "key": "",
            "hosts": "",
        }.items():
            path = self.root / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value)
            path.chmod(0o600)
        for folder in (
            "sys/kernel/config/netconsole/other",
            "sys/class/net/enp1s0/device",
            "sys/fs/pstore",
            "sys/module/netconsole",
        ):
            (self.root / folder).mkdir(parents=True)
        return cfg

    def test_linux_003_preflight(self) -> None:
        from sleeptrace.linux import Linux

        config = self.fixture()
        system = Linux(self.root)
        report = system.preflight(config)
        self.assertEqual(report["kernel"], "6.8.0")
        self.assertEqual(report["sleep_modes"], "[s2idle] deep")
        self.assertTrue(report["pstore_visible"])
        for name, invalid in [
            ("sys/power/mem_sleep", "s2idle [deep]"),
            ("sys/power/pm_test", "none [devices]"),
            ("etc/os-release", "ID=ubuntu\nVERSION_ID=22.04"),
        ]:
            path = self.root / name
            old = path.read_text()
            path.write_text(invalid)
            with self.assertRaises(ValueError):
                system.preflight(config)
            path.write_text(old)
        (self.root / "sys/class/net/enp1s0/wireless").mkdir()
        with self.assertRaises(ValueError):
            system.preflight(config)
        self.assertFalse((self.root / "dev/kmsg").read_bytes())

    def test_linux_004_rollback(self) -> None:
        from sleeptrace.linux import Linux

        cfg = replace(self.fixture(), network="temporary")
        system = Linux(self.root)
        calls: list[str] = []

        def ip(*args: str) -> str:
            if "show" in args:
                return "[]" if "route" in args else '[{"flags":[],"addr_info":[]}]'
            if "get" in args:
                return '[{"dev":"enp1s0","gateway":"192.0.2.1"}]'
            calls.append(" ".join(args))
            return ""

        with patch.object(system, "ip", ip), self.assertRaises(ValueError):
            with system.network(cfg):
                self.fail("routed path accepted")
        self.assertEqual(len(calls), 6)
        self.assertIn("link set dev enp1s0 up", calls[0])
        self.assertIn("addr add", calls[1])
        self.assertIn("route add", calls[2])
        self.assertEqual(
            calls[3:],
            [
                calls[2].replace(" add ", " del "),
                calls[1].replace(" add ", " del "),
                calls[0].replace(" up", " down"),
            ],
        )

    def test_linux_005_netconsole(self) -> None:
        from sleeptrace.linux import Linux
        from sleeptrace import Session

        cfg = self.fixture()
        system = Linux(self.root)
        session = Session()
        target = system.targets / session.session
        printk = self.root / "proc/sys/kernel/printk"

        def remove(path: Path) -> None:
            self.assertEqual(path, target)
            self.assertEqual((path / "enabled").read_text().strip(), "0")
            for item in path.iterdir():
                item.unlink()
            path.rmdir()

        with (
            patch.object(system, "remove_target", remove),
            self.assertRaises(TimeoutError),
        ):
            with system.netconsole(cfg, session, "02:00:00:00:00:02"):
                self.assertEqual(
                    (target / "remote_ip").read_text().strip(), cfg.receiver
                )
                self.assertEqual((target / "enabled").read_text().strip(), "1")
                system.emit(session)
                self.assertGreater(int(printk.read_text().split()[0]), 5)
                self.assertEqual(
                    (self.root / "dev/kmsg").read_text().strip(), "<5>" + session.marker
                )
                raise TimeoutError("missing marker")
        self.assertEqual(printk.read_text().split(), ["4", "4", "1", "7"])
        self.assertEqual(list(system.targets.iterdir()), [system.targets / "other"])

    def test_linux_006_check(self) -> None:
        import socket
        import shutil
        from ipaddress import IPv4Interface
        from sleeptrace.linux import Linux
        from sleeptrace.capture import check

        cfg = self.fixture()
        system = Linux(self.root)
        (self.root / "run").mkdir()
        remote = self.root / "remote"
        remote.mkdir(mode=0o700)
        script = self.root / "ssh"
        script.write_text('#!/bin/bash\nexec /bin/sh -c "exec ${!#}"\n')
        script.chmod(0o700)
        self.enterContext(patch("sleeptrace.remote.SSH", str(script)))
        sender = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sender.bind(("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            target = probe.getsockname()
        cfg = replace(
            cfg,
            source=IPv4Interface("127.0.0.1/8"),
            receiver="127.0.0.1",
            remote_dir=remote,
            source_port=sender.getsockname()[1],
            receiver_port=target[1],
            receiver_lifetime=10,
            marker_timeout=3,
        )

        def ip(*args: str) -> str:
            return {
                "addr": '[{"flags":["UP"],"addr_info":[{"local":"127.0.0.1","prefixlen":8}]}]',
                "route": '[{"prefsrc":"127.0.0.1","dev":"enp1s0"}]',
                "neigh": '[{"dst":"127.0.0.1","dev":"enp1s0","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]}]',
            }[args[0]]

        from sleeptrace import Session

        write = system.emit

        def emit(session: Session) -> None:
            write(session)
            sender.sendto((self.root / "dev/kmsg").read_bytes(), target)

        self.enterContext(patch.object(system, "ip", ip))
        self.enterContext(patch.object(system, "emit", emit))
        self.enterContext(patch.object(system, "remove_target", shutil.rmtree))
        session = check(cfg, system)
        self.assertFalse(session.pending_remote)
        self.assertEqual(session.transition, "check")
        self.assertEqual(session.evidence.pstore, "disabled")
        self.assertIn(
            session.marker, (self.root / session.artifacts["netconsole"]).read_text()
        )
        self.assertEqual(
            json.loads((self.root / session.artifacts["preflight"]).read_text())[
                "phase"
            ],
            "preflight",
        )
        self.assertEqual(list(system.targets.iterdir()), [system.targets / "other"])

    def test_linux_007_busy(self) -> None:
        from sleeptrace.linux import Linux
        from sleeptrace.capture import check

        cfg = self.fixture()
        (self.root / "run").mkdir()
        system = Linux(self.root)
        with system.lock(), self.assertRaises(BlockingIOError):
            check(cfg, system)
        self.assertFalse(list(self.root.glob("*.owner")))

    def test_linux_008_pstore(self) -> None:
        from sleeptrace import Session
        from sleeptrace.linux import Linux
        from sleeptrace.capture import recover

        cfg = self.fixture()
        (self.root / "run").mkdir()
        session = Session()
        session.save(self.root)
        incident = self.root / "var/lib/systemd/pstore/123/001"
        incident.mkdir(parents=True)
        original = incident / "dmesg-efi-1"
        original.write_text("[ 1.5] " + session.marker + "\n")
        (incident / "dmesg-efi-2").write_bytes(b"panic\xff")
        cfg.ssh_key.unlink()
        with self.assertRaises(PermissionError):
            recover(cfg, Linux(self.root), session.session)
        retrieved = Session.load(self.root, session.session)
        self.assertEqual(retrieved.evidence.pstore, "available")
        self.assertEqual(retrieved.pending_remote, session.pending_remote)
        copy = self.root / session.artifacts["pstore"] / "archive/123/001"
        self.assertEqual((copy / "dmesg-efi-2").read_bytes(), b"panic\xff")
        self.assertEqual((copy / original.name).read_bytes(), original.read_bytes())

    def test_linux_009_uncertain(self) -> None:
        from sleeptrace import Session
        from sleeptrace.pstore import archive

        cfg = self.fixture()
        session = Session()
        session.save(self.root)
        record = self.root / "sys/fs/pstore/dmesg-ramoops-0"
        for text in [
            session.marker + "-wrong",
            session.marker + "\n" + Session().marker,
            "no marker",
        ]:
            record.write_text(text)
            self.assertEqual(
                archive(cfg, self.root, session).evidence.pstore, "pending"
            )
        record.write_text(session.marker + "\npanic")
        self.assertEqual(archive(cfg, self.root, session).evidence.pstore, "available")
        self.assertTrue(record.exists())

    def test_linux_010_cli(self) -> None:
        from sleeptrace.cli import main
        from io import StringIO
        from sleeptrace.linux import Linux

        cfg = self.fixture()
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
            patch("sleeptrace.cli.os.geteuid", return_value=0),
            patch.object(Config, "load", return_value=cfg),
            patch("sleeptrace.cli.Linux", return_value=Linux(self.root)),
        ):
            self.assertEqual(main(["preflight", "--json"]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["kernel"], "6.8.0")
            (self.root / "sys/power/mem_sleep").write_text("[deep]")
            self.assertEqual(main(["preflight"]), 1)
            self.assertIn("s2idle", stderr.getvalue())
        self.assertFalse((self.root / "dev/kmsg").read_bytes())

    def test_linux_011_unsafe_state(self) -> None:
        from sleeptrace.capture import recover
        from sleeptrace.linux import Linux
        from sleeptrace import Session

        cfg = self.fixture()
        (self.root / "run").mkdir()
        self.root.chmod(0o755)
        with self.assertRaises(PermissionError):
            recover(cfg, Linux(self.root), Session().session)

    def test_linux_012_partial_setup(self) -> None:
        from sleeptrace.linux import Linux

        system = Linux(self.root)
        cfg = replace(self.fixture(), network="temporary")
        changes: list[str] = []

        def ip(*args: str) -> str:
            if "show" in args:
                return (
                    "[]"
                    if "route" in args
                    else '[{"flags":[],"addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64}]}]'
                )
            if "route" in args:
                raise OSError("route failed")
            changes.append(" ".join(args))
            return ""

        with (
            patch.object(system, "ip", ip),
            self.assertRaisesRegex(OSError, "route failed"),
        ):
            with system.network(cfg):
                self.fail("failed route accepted")
        self.assertEqual(len(changes), 4)
        self.assertIn("addr del", changes[-2])
        self.assertIn("link set dev enp1s0 down", changes[-1])
