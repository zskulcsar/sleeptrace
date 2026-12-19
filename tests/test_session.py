# SPDX-License-Identifier: GPL-2.0-only
"""Behavioral tests of the public session protocol."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sleeptrace import Evidence, Session


class ProtocolTests(unittest.TestCase):
    def test_v1_001_generic(self) -> None:
        session = Session()
        data = json.loads(session.dumps())
        self.assertEqual(data["schema_version"], 1)
        self.assertRegex(data["session"], r"^st-[0-9a-f]{32}$")
        self.assertNotEqual(session.session, Session().session)
        self.assertEqual(data["transition"], "s2idle")
        self.assertIsNone(data["profile"])
        self.assertEqual(data["mitigation"], "disabled")
        self.assertEqual(session.marker, f"sleeptrace session={session.session}")
        self.assertEqual(
            session.pending_remote,
            tuple(
                session.session + suffix
                for suffix in (".json", ".log", ".preflight.log", ".resume.log")
            ),
        )
        self.assertEqual(Session.loads(session.dumps()), session)

    def test_v1_002_reject_untrusted_manifest(self) -> None:
        text = Session().dumps()
        data = json.loads(text)
        for invalid in (
            "{}",
            "[]",
            '{"session":"bad",' + text[1:],
            *(
                json.dumps(data | change)
                for change in (
                    {"session": "../bad"},
                    {"session": None},
                    {"transition": "mem"},
                    {"schema_version": True},
                    {"schema_version": 2},
                    {"created_at": "yesterday"},
                    {"profile": "unknown"},
                    {"mitigation": "runtime"},
                    {"path": "/tmp"},
                    {"mitigation": ["runtime"]},
                )
            ),
        ):
            with self.assertRaises(ValueError):
                Session.loads(invalid)

    def test_v1_003_recovery(self) -> None:
        session = Session(
            profile="lenovo-yoga-14akp10",
            mitigation="runtime",
            evidence=Evidence(fwtrace="pending"),
        )
        self.assertIn(session.session + ".fwtrace.log", session.pending_remote)
        for key in ("receiver", "netconsole", "preflight", "fwtrace"):
            session = session.record(key, "available")
        session = session.record("resume", "missing")
        self.assertFalse(session.pending_remote)
        self.assertEqual(session.evidence.pstore, "pending")
        self.assertEqual(session, Session.loads(session.dumps()))
        self.assertEqual(
            session.record("pstore", "available").evidence.resume, "missing"
        )
        generic = Session()
        self.assertEqual(
            generic.record("pstore", "missing").pending_remote, generic.pending_remote
        )
        for key in ("fwtrace", "unknown"):
            with self.assertRaises(ValueError):
                Session().record(key, "available")
        with self.assertRaises(ValueError):
            session.record("netconsole", "missing")

    def test_v1_004_restart(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            original = Session()
            path = original.save(root)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            restarted = Session.load(root, original.session)
            updated = restarted.record("netconsole", "available")
            updated.save(root)
            with self.assertRaises(ValueError):
                original.record("pstore", "available").save(root)
            recovered = Session.load(root, original.session)
            self.assertEqual(recovered, updated)
            self.assertEqual(recovered.evidence.pstore, "pending")
            recovered.record("pstore", "available").save(root)
            self.assertEqual(
                Session.load(root, original.session).pending_remote,
                updated.pending_remote,
            )

    def test_v1_005_wrong_identity(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            original = Session()
            path = original.save(root)
            other = Session().save(root)
            path.write_bytes(other.read_bytes())
            with self.assertRaises(ValueError):
                Session.load(root, original.session)
            with self.assertRaises(ValueError):
                Session.load(root, "../outside")
            path.unlink()
            path.symlink_to(other)
            with self.assertRaises(OSError):
                original.save(root)

    def test_v1_006_outcome(self) -> None:
        from dataclasses import replace

        with TemporaryDirectory() as directory:
            root = Path(directory)
            session = Session()
            session.save(root)
            rebooted = replace(session, recovery="reboot")
            rebooted.save(root)
            self.assertEqual(Session.load(root, session.session).outcome, "unknown")
            confirmed = replace(rebooted, outcome="failed_resume")
            confirmed.save(root)
            with self.assertRaises(ValueError):
                replace(confirmed, outcome="resumed").save(root)
            with self.assertRaises(ValueError):
                replace(session, recovery="other")

    def test_v1_007_inventory(self) -> None:
        session = Session()
        data = json.loads(session.dumps())
        for change in (
            {"netconsole": "disabled"},
            {"fwtrace": "pending"},
            {"pstore": True},
            {"file": "../other"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                Session.loads(
                    json.dumps(data | {"evidence": data["evidence"] | change})
                )
        self.assertEqual(session.artifacts["kernel"], session.session + ".kernel.log")
        self.assertNotIn("fwtrace", session.artifacts)
        self.assertEqual(
            session.record("resume", "missing").artifacts, session.artifacts
        )
