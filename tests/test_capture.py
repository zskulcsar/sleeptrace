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
from sleeptrace.linux import Linux
from sleeptrace.profile import PROFILES, Profile
from sleeptrace import Session

EXAMPLE = (
    Path(__file__).resolve().parents[1] / "config/capture.conf.example"
).read_text()
PROFILE = "lenovo-yoga-14akp10"


class FixtureProfile(Profile):
    """Model partial profile mutations using files on the synthetic platform."""

    def profile_detect(self) -> bool:
        return True

    def step(self, name: str) -> None:
        (self.root / name).touch()
        if (self.root / ("fail-" + name)).exists():
            raise OSError(name)

    def profile_arm(self, session: Session) -> None:
        if session.marker not in (self.root / "dev/kmsg").read_text():
            raise AssertionError("armed before marker")
        self.step("armed")

    def profile_before_suspend(self, session: Session) -> None:
        if not (self.root / "armed").exists():
            raise AssertionError("not armed")
        self.step("prepared")

    def profile_after_resume(self, session: Session, status: int) -> None:
        (self.root / "status").write_text(str(status))
        self.step("returned")

    def profile_collect(self, session: Session) -> dict[str, object]:
        self.step("collected")
        return {"status": int((self.root / "status").read_text())}

    def profile_disarm(self) -> None:
        (self.root / "armed").unlink(missing_ok=True)
        self.fail_once("disarm")

    def profile_cleanup(self) -> None:
        for name in ("prepared", "status", "returned", "collected"):
            (self.root / name).unlink(missing_ok=True)
            self.fail_once("cleanup")

    def fail_once(self, name: str) -> None:
        trigger = self.root / ("fail-" + name)
        if trigger.exists():
            trigger.unlink()
            raise OSError(name)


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

    def capture_path(self) -> tuple[Config, Linux]:
        import socket
        import shutil
        from ipaddress import IPv4Interface
        from sleeptrace.linux import Linux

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
        return cfg, system

    def test_linux_006_check(self) -> None:
        from sleeptrace.capture import check

        cfg, system = self.capture_path()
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

    def test_profile_001_selection(self) -> None:
        from sleeptrace.capture import check

        self.assertIsNone(Config.parse(EXAMPLE).profile)
        explicit = Config.parse(EXAMPLE + f"\nprofile={PROFILE}\n")
        self.assertEqual(explicit.profile, PROFILE)
        for name in ("auto", "../profile", "$(id)", PROFILE + "\nprofile=" + PROFILE):
            with self.assertRaises(ValueError):
                Config.parse(EXAMPLE + "\nprofile=" + name)
        cfg, system = self.capture_path()
        with self.assertRaisesRegex(ValueError, "unavailable"):
            check(replace(cfg, profile=PROFILE), system)
        self.assertFalse(list(cfg.remote_dir.iterdir()))

    def test_profile_002_gates(self) -> None:
        from sleeptrace.capture import check
        from sleeptrace.suspend import cycle
        from sleeptrace.cli import main
        from io import StringIO

        cfg, system = self.capture_path()
        cfg = replace(cfg, profile=PROFILE)

        class Probe(Profile):
            def profile_detect(self) -> bool:
                return (self.root / "supported").exists()

            def profile_preflight(self) -> None:
                if not (self.root / "compatible").exists():
                    raise ValueError("incompatible topology")

            def profile_arm(self, session: Session) -> None:
                raise AssertionError("unexpected arm")

        self.enterContext(patch.dict(PROFILES, {PROFILE: Probe}))
        with self.assertRaisesRegex(ValueError, "mismatch"):
            check(cfg, system)
        (self.root / "supported").touch()
        with self.assertRaisesRegex(ValueError, "incompatible topology"):
            cycle(cfg, system, lambda _: self.fail("unexpected delegation"))
        self.assertFalse(list(cfg.remote_dir.iterdir()))
        (self.root / "compatible").touch()
        with (
            patch("sleeptrace.cli.os.geteuid", return_value=0),
            patch.object(Config, "load", return_value=cfg),
            patch("sleeptrace.cli.Linux", return_value=system),
            patch("sys.stdout", new_callable=StringIO) as output,
        ):
            self.assertEqual(main(["preflight", "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue())["profile"], PROFILE)
        self.assertEqual(check(cfg, system).profile, PROFILE)

    def test_profile_003_cycle(self) -> None:
        from sleeptrace.suspend import cycle

        cfg, system = self.capture_path()
        self.enterContext(patch.dict(PROFILES, {PROFILE: FixtureProfile}))

        def delegate(session: Session) -> int:
            self.assertTrue((self.root / "prepared").exists())
            self.assertEqual(Session.load(self.root, session.session).profile, PROFILE)
            return 0

        result = cycle(replace(cfg, profile=PROFILE), system, delegate)
        snapshot = json.loads((self.root / result.artifacts["resume"]).read_text())
        self.assertEqual(snapshot["profile_data"], {"status": 0})
        self.assertEqual(result.evidence.fwtrace, "disabled")
        self.assertFalse((self.root / "armed").exists())
        self.assertFalse((self.root / "prepared").exists())

    def test_profile_004_rollback(self) -> None:
        from sleeptrace.suspend import cycle

        cfg, system = self.capture_path()
        instances: list[FixtureProfile] = []

        class RollbackProfile(FixtureProfile):
            def __init__(self, root: Path) -> None:
                super().__init__(root)
                instances.append(self)

        self.enterContext(patch.dict(PROFILES, {PROFILE: RollbackProfile}))
        for phase in (
            "armed",
            "prepared",
            "returned",
            "collected",
            "disarm",
            "cleanup",
        ):
            with self.subTest(phase=phase):
                before = set(self.root.glob("*.manifest.json"))
                trigger = self.root / ("fail-" + phase)
                trigger.touch()
                calls: list[str] = []

                def delegate(session: Session) -> int:
                    calls.append(session.session)
                    return 0

                with self.assertRaisesRegex(OSError, phase):
                    cycle(replace(cfg, profile=PROFILE), system, delegate)
                trigger.unlink(missing_ok=True)
                for name in ("armed", "prepared", "status", "returned", "collected"):
                    self.assertFalse((self.root / name).exists(), name)
                restored = set(self.root.iterdir())
                instances[-1].profile_disarm()
                instances[-1].profile_cleanup()
                self.assertEqual(set(self.root.iterdir()), restored)
                self.assertFalse(list(self.root.glob("*.boot")))
                self.assertEqual(
                    list(system.targets.iterdir()), [system.targets / "other"]
                )
                (manifest,) = set(self.root.glob("*.manifest.json")) - before
                saved = Session.loads(manifest.read_text())
                if phase in ("armed", "prepared"):
                    self.assertEqual(calls, [])
                    self.assertEqual(saved.outcome, "aborted")
                else:
                    self.assertEqual(calls, [saved.session])
                    self.assertEqual(saved.outcome, "resumed")
                    self.assertFalse(saved.pending_remote)
                    self.assertIn(
                        "profile_error",
                        (self.root / saved.artifacts["resume"]).read_text(),
                    )

    def test_profile_005_delegate_error(self) -> None:
        import subprocess
        from sleeptrace.report import render
        from sleeptrace.suspend import cycle

        cfg, system = self.capture_path()
        self.enterContext(patch.dict(PROFILES, {PROFILE: FixtureProfile}))
        (self.root / "fail-disarm").touch()
        with (
            self.assertLogs(level="WARNING"),
            self.assertRaises(subprocess.CalledProcessError) as error,
        ):
            cycle(replace(cfg, profile=PROFILE), system, lambda _: 7)
        self.assertEqual(error.exception.returncode, 7)
        report = json.loads(render(self.root, "report", None, None, True, None, None))[
            "sessions"
        ][0]
        self.assertEqual(report["outcome"], "aborted")
        self.assertEqual(report["snapshots"][-1]["profile_data"], {"status": 7})
        self.assertEqual(report["snapshots"][-1]["profile_error"], "profile_disarm")
        self.assertFalse((self.root / "armed").exists())

    def test_sleep_001_cycle(self) -> None:
        from sleeptrace.suspend import cycle

        cfg, system = self.capture_path()
        calls = []

        def delegate(session: Session) -> int:
            calls.append(session.session)
            (self.root / "run/sleeptrace").mkdir()
            (self.root / "run/sleeptrace" / (session.session + ".ram.log")).write_text(
                "delegate_status=0\n"
            )
            self.assertTrue((system.targets / session.session / "enabled").exists())
            self.assertTrue((self.root / (session.session + ".boot")).is_file())
            self.assertEqual(
                Session.load(self.root, session.session).outcome, "unknown"
            )
            return 0

        result = cycle(cfg, system, delegate)
        self.assertEqual(calls, [result.session])
        self.assertEqual(result.outcome, "resumed")
        self.assertEqual(result.recovery, "same_boot")
        self.assertFalse(list(self.root.glob("*.boot")))
        self.assertEqual(result.evidence.pstore, "missing")
        self.assertEqual(result.evidence.kernel, "missing")
        self.assertIn(
            "delegate_status=0", (self.root / result.artifacts["resume"]).read_text()
        )
        self.assertFalse(result.pending_remote)
        self.assertEqual(result, Session.load(self.root, result.session))
        self.assertEqual(
            json.loads((self.root / result.artifacts["resume"]).read_text())["phase"],
            "resume",
        )
        self.assertEqual(list(system.targets.iterdir()), [system.targets / "other"])

    def test_sleep_002_gates(self) -> None:
        from sleeptrace.suspend import cycle
        from sleeptrace import Remote

        cfg, system = self.capture_path()

        def forbidden(session: Session) -> int:
            self.fail("unexpected delegation")

        with system.lock(), self.assertRaises(BlockingIOError):
            cycle(cfg, system, forbidden)
        for boundary, method in [
            (system, "network"),
            (Remote, "start"),
            (system, "snapshot"),
            (Remote, "wait_marker"),
        ]:
            with (
                self.subTest(method=method),
                patch.object(boundary, method, side_effect=TimeoutError(method)),
                self.assertRaises(TimeoutError),
            ):
                cycle(cfg, system, forbidden)
        attempts = [
            Session.loads(path.read_text())
            for path in self.root.glob("*.manifest.json")
        ]
        self.assertEqual([s.outcome for s in attempts], ["aborted"] * 4)
        self.assertFalse(list(self.root.glob("*.boot")))
        self.assertEqual(list(system.targets.iterdir()), [system.targets / "other"])

    def test_sleep_003_error(self) -> None:
        from sleeptrace.suspend import cycle
        import subprocess

        cfg, system = self.capture_path()
        calls: list[str] = []

        def fail(session: Session) -> int:
            calls.append(session.session)
            return 7

        with self.assertRaises(subprocess.CalledProcessError) as caught:
            cycle(cfg, system, fail)
        self.assertEqual(caught.exception.returncode, 7)
        self.assertEqual(len(calls), 1)
        attempt = Session.load(self.root, calls[0])
        self.assertEqual(attempt.outcome, "aborted")
        self.assertFalse(attempt.pending_remote)
        self.assertEqual(list(system.targets.iterdir()), [system.targets / "other"])
        self.assertEqual((self.root / "proc/sys/kernel/printk").read_text(), "4 4 1 7")

    def test_sleep_004_storage_loss(self) -> None:
        from sleeptrace.systemd import bridge
        import shutil

        self.fixture()
        sid = Session().session
        helper = self.root / "helper.sh"
        shutil.copyfile(Path(__file__).parents[1] / "src/sleeptrace/resume.sh", helper)
        fake = self.root / "fake"
        fake.write_text(
            "#!/bin/bash\n[[ $1 == suspend ]] || exit 9\n/bin/rm -- helper.sh fake\nexit 4\n"
        )
        fake.chmod(0o700)
        report = self.root / "ram.log"
        with fake.open("rb") as program:
            result = bridge(self.root, program.fileno(), helper, report, sid)
        self.assertEqual(result, 4)
        self.assertFalse(helper.exists())
        self.assertIn("delegate_status=4", report.read_text())
        self.assertIn("mem_sleep=[s2idle] deep", report.read_text())
        self.assertIn(sid, (self.root / "dev/kmsg").read_text())

    def test_sleep_005_guard(self) -> None:
        from sleeptrace.systemd import require_unit

        with self.assertRaises(PermissionError):
            require_unit()

    def test_sleep_009_pinned_binary(self) -> None:
        from sleeptrace.systemd import verify_package_file
        import hashlib

        fake = self.root / "fake"
        fake.write_bytes(b"original package contents")
        digest = hashlib.md5(fake.read_bytes(), usedforsecurity=False).hexdigest()
        record = digest + "  usr/lib/systemd/systemd-sleep\n"
        with fake.open("rb") as program:
            verify_package_file(program.fileno(), record)
            with self.assertRaises(PermissionError):
                verify_package_file(program.fileno(), record + "\n" + record)
            fake.write_bytes(b"replacement")
            with self.assertRaises(PermissionError):
                verify_package_file(program.fileno(), record)

    def test_sleep_006_interrupted(self) -> None:
        from sleeptrace.suspend import cycle
        from sleeptrace.capture import recover_pending

        cfg, system = self.capture_path()

        def interrupt(session: Session) -> int:
            raise InterruptedError("simulated lost caller")

        with self.assertRaises(InterruptedError):
            cycle(cfg, system, interrupt)
        (checkpoint,) = self.root.glob("*.boot")
        sid = checkpoint.stem
        self.assertEqual(recover_pending(cfg, system), [])
        (self.root / "proc/sys/kernel/random/boot_id").write_text("next-boot")
        (self.root / "sys/fs/pstore/panic").write_text(
            Session.load(self.root, sid).marker + "\n"
        )
        key = cfg.ssh_key
        key.unlink()
        with self.assertRaises(ExceptionGroup):
            recover_pending(cfg, system)
        recovered = Session.load(self.root, sid)
        self.assertEqual(recovered.recovery, "reboot")
        self.assertEqual(recovered.outcome, "unknown")
        self.assertEqual(recovered.evidence.pstore, "available")
        key.touch(mode=0o600)
        (result,) = recover_pending(cfg, system)
        self.assertEqual(result.evidence.netconsole, "available")
        self.assertEqual(result.evidence.resume, "pending")
        self.assertEqual(result.evidence.kernel, "missing")

    def test_sleep_007_management(self) -> None:
        from sleeptrace.cli import main
        from io import StringIO

        cfg, system = self.capture_path()
        output = StringIO()
        with (
            patch("sys.stdout", output),
            patch("sleeptrace.cli.os.geteuid", return_value=0),
            patch.object(Config, "load", return_value=cfg),
            patch("sleeptrace.cli.Linux", return_value=system),
            patch(
                "sleeptrace.systemd.bridge",
                side_effect=AssertionError("unexpected delegation"),
            ),
        ):
            for operation in ("preflight", "check", "recover-pending"):
                self.assertEqual(main([operation, "--json"]), 0)
            (session,) = self.root.glob("*.manifest.json")
            self.assertEqual(
                main(["recover", Session.loads(session.read_text()).session]), 0
            )

    def test_sleep_008_upload_interrupted(self) -> None:
        from sleeptrace import Remote
        from sleeptrace.capture import recover_pending
        from sleeptrace.suspend import cycle

        cfg, system = self.capture_path()
        upload = Remote.upload

        def disconnect(remote: Remote, session: Session, key: str, data: bytes) -> None:
            if key == "resume":
                raise ConnectionError("lost SSH after resume")
            upload(remote, session, key, data)

        with (
            patch.object(Remote, "upload", disconnect),
            self.assertRaises(ConnectionError),
        ):
            cycle(cfg, system, lambda _: 0)
        (checkpoint,) = self.root.glob("*.boot")
        attempt = Session.load(self.root, checkpoint.stem)
        self.assertEqual(attempt.outcome, "resumed")
        self.assertEqual(attempt.evidence.resume, "available")
        self.assertTrue((self.root / attempt.artifacts["resume"]).is_file())
        (self.root / "proc/sys/kernel/random/boot_id").write_text("later-boot")
        (result,) = recover_pending(cfg, system)
        self.assertEqual(result.recovery, "same_boot")
        self.assertFalse(result.pending_remote)
        self.assertFalse(checkpoint.exists())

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
