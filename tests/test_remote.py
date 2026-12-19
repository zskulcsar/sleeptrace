# SPDX-License-Identifier: GPL-2.0-only
"""Loopback tests with real receiver processes and no external network."""

import json
import socket
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

from sleeptrace import Evidence, Remote, Session

HOST = "127.0.0.1"


class RemoteTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.session = Session()
        self.sender = self.udp()
        with self.udp() as probe:
            self.target = probe.getsockname()

    def udp(self, address: str = HOST, port: int = 0) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind((address, port))
        return sock

    def test_remote_001_packets(self) -> None:
        from sleeptrace.receiver import capture
        from concurrent.futures import ThreadPoolExecutor

        sid = self.session.session
        marker = self.session.marker.encode()
        meta = self.root / (sid + ".json")
        with ThreadPoolExecutor() as worker:
            result = worker.submit(
                capture,
                self.root,
                sid,
                self.target,
                self.sender.getsockname(),
                1,
                "a" * 64,
            )
            limit = time.monotonic() + 2
            while not meta.exists() and time.monotonic() < limit and not result.done():
                time.sleep(0.01)
            if result.done():
                result.result()
            self.assertFalse(json.loads(meta.read_bytes())["acknowledged"])
            self.udp().sendto(marker, self.target)
            with self.udp("127.0.0.2", self.sender.getsockname()[1]) as wrong:
                wrong.sendto(b"wrong address", self.target)
            self.sender.sendto(marker + b"-suffix", self.target)
            self.sender.sendto(b"prefix\n" + marker, self.target)
            self.sender.sendto(b"kernel record", self.target)
            log = self.root / (sid + ".log")
            while b"kernel record" not in log.read_bytes() and not result.done():
                time.sleep(0.01)
            self.assertFalse(json.loads(meta.read_bytes())["acknowledged"])
            self.sender.sendto(b"<6>[    3.123456] " + marker + b"\n", self.target)
            result.result(timeout=3)
        status = json.loads(meta.read_bytes())
        self.assertTrue(status["acknowledged"])
        self.assertEqual(status["state"], "expired")
        self.assertNotIn(b"wrong address", log.read_bytes())
        self.assertEqual(len(log.read_bytes().splitlines()), 4)

    def test_remote_002_ownership(self) -> None:
        from sleeptrace.receiver import launch, control

        sid = self.session.session
        secret = "f" * 64
        launch(self.root, sid, self.target, self.sender.getsockname(), 8, secret)
        path = self.root / (sid + ".json")
        saved = json.loads(path.read_bytes())
        try:
            self.assertNotIn(secret, path.read_text())
            with self.assertRaises(PermissionError):
                control(self.root, sid, "0" * 64, "stop")
            for key, value in [
                ("pid", 1),
                ("start_ticks", 1),
                ("executable", [1, 2]),
                ("session", Session().session),
            ]:
                path.write_text(json.dumps(saved | {key: value}))
                with self.assertRaises(PermissionError):
                    control(self.root, sid, secret, "stop")
            path.write_text(json.dumps(saved | {"acknowledged": True}))
            self.assertFalse(control(self.root, sid, secret, "check")["acknowledged"])
        finally:
            path.write_text(json.dumps(saved))
            self.assertEqual(
                control(self.root, sid, secret, "stop")["state"], "stopped"
            )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
            free.bind(self.target)

    def fake_ssh(self) -> Remote:
        fake = self.root / "ssh"
        fake.write_text("""#!/usr/bin/python3
import os,sys,subprocess
assert 'StrictHostKeyChecking=yes' in sys.argv
assert 'BatchMode=yes' in sys.argv
assert 'IdentitiesOnly=yes' in sys.argv
assert 'IdentityAgent=none' in sys.argv
assert 'UserKnownHostsFile='+os.path.dirname(sys.argv[0])+'/hosts' in sys.argv
assert sys.argv[-2]=='capture@127.0.0.1'
if os.path.exists(os.path.join(os.path.dirname(sys.argv[0]),'corrupt')):
    raw = sys.stdin.buffer.read()
    out = subprocess.check_output(['/bin/sh','-c',sys.argv[-1]],input=raw)
    sys.stdout.buffer.write(out[:-1] if out.endswith(b'baseline') else out)
    sys.exit(0)
os.execl('/bin/sh','sh','-c','exec '+sys.argv[-1])
""")
        fake.chmod(0o700)
        self.enterContext(patch("sleeptrace.remote.SSH", str(fake)))
        for file in ("key", "hosts"):
            (self.root / file).touch(mode=0o600)
        remote_dir = self.root / "remote"
        remote_dir.mkdir(mode=0o700)

        return Remote(
            host=HOST,
            user="capture",
            port=22,
            key=self.root / "key",
            known_hosts=self.root / "hosts",
            directory=remote_dir,
            state=self.root,
        )

    def test_remote_003_restart(self) -> None:
        from dataclasses import replace

        remote = self.fake_ssh()
        session = Session(
            profile="lenovo-yoga-14akp10", evidence=Evidence(fwtrace="pending")
        )
        sid = session.session
        remote.start(session, self.target[1], self.sender.getsockname(), 15)
        try:
            with self.assertRaises(TimeoutError):
                remote.wait_marker(session, timeout=0.1)
            self.sender.sendto(session.marker.encode(), self.target)
            remote.wait_marker(session, timeout=2)
            remote.upload(session, "preflight", b"baseline")
            remote.upload(session, "fwtrace", b"trace\x00\xff")
        finally:
            replace(remote).stop(session)
        recovered = replace(remote).collect(sid)
        self.assertEqual(recovered.pending_remote, (sid + ".resume.log",))
        self.assertEqual(recovered.evidence.pstore, "pending")
        self.assertEqual(
            (self.root / (sid + ".fwtrace.log")).read_bytes(), b"trace\x00\xff"
        )
        self.assertIn(session.marker, (self.root / (sid + ".log")).read_text())
        remote.upload(session, "resume", b"late evidence")
        self.assertEqual(replace(remote).collect(sid).pending_remote, ())
        self.assertEqual(
            (self.root / (sid + ".resume.log")).read_bytes(), b"late evidence"
        )

    def test_remote_004_interrupted(self) -> None:
        remote = self.fake_ssh()
        session = self.session
        remote.start(session, self.target[1], self.sender.getsockname(), 10)
        try:
            remote.upload(session, "preflight", b"baseline")
            remote.upload(session, "resume", b"recovered")
        finally:
            remote.stop(session)
        corrupt = self.root / "corrupt"
        corrupt.touch()
        with self.assertRaises(ExceptionGroup):
            remote.collect(session.session)
        preflight = session.artifacts["preflight"]
        self.assertFalse((self.root / preflight).exists())
        self.assertEqual(
            Session.load(self.root, session.session).pending_remote, (preflight,)
        )
        corrupt.unlink()
        self.assertFalse(remote.collect(session.session).pending_remote)

    def test_remote_005_boundaries(self) -> None:
        remote = self.fake_ssh()
        with self.assertRaises(ValueError):
            remote.upload(self.session, "fwtrace", b"not declared")
        with self.assertRaises(ValueError):
            remote.start(self.session, self.target[1], ("0.0.0.0", 1234), 10)
        remote.key.unlink()
        remote.key.symlink_to(remote.known_hosts)
        with self.assertRaises(PermissionError):
            remote.start(self.session, self.target[1], self.sender.getsockname(), 10)
        self.assertFalse(list(self.root.glob("*.owner")))

    def test_remote_006_marker_failure_cleanup(self) -> None:
        remote = self.fake_ssh()
        with self.assertRaises(TimeoutError):
            with remote.recording(
                self.session, self.target[1], self.sender.getsockname(), 10
            ):
                remote.wait_marker(self.session, timeout=0.2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
            free.bind(self.target)
        meta = json.loads(
            (remote.directory / self.session.artifacts["receiver"]).read_bytes()
        )
        self.assertEqual(meta["state"], "stopped")
        self.assertFalse(meta["acknowledged"])
