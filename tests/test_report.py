# SPDX-License-Identifier: GPL-2.0-only
"""Offline reporting and reproducible synthetic archive."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from sleeptrace import Session
from sleeptrace.cli import main

PAIR = Path(__file__).resolve().parents[1] / "examples/resume-pair"
GOOD, BAD = ("st-" + str(i).zfill(32) for i in (1, 2))


def build_pair(root: Path) -> None:
    """Convert the normalized example to v1 archives, preserving source lines."""
    root.mkdir(mode=0o700)
    for i, sid in enumerate((GOOD, BAD), 1):
        created = f"2026-01-0{i}T00:00:00+00:00"
        s = Session(
            session=sid,
            created_at=created,
            outcome="resumed" if i == 1 else "failed_resume",
            recovery="same_boot" if i == 1 else "reboot",
        )
        for key in s.artifacts:
            available = key == "netconsole" or (key == "pstore" and i == 2)
            s = s.record(key, "available" if available else "missing")
        for channel in ["remote"] if i == 1 else ["remote", "pstore"]:
            raw = (
                (PAIR / f"run-0{i}.{channel}.txt")
                .read_text()
                .replace(f"kernel marker session=run-0{i}", s.marker)
            )
            if channel == "remote":
                (root / f"{sid}.log").write_text(
                    "".join(
                        json.dumps(dict(message=line, received_at=created)) + "\n"
                        for line in raw.splitlines()
                    )
                )
            else:
                dest = root / f"{sid}.pstore/archive/incident"
                dest.mkdir(parents=True)
                (dest / "panic").write_text(raw)
        s.save(root)


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "archive"
        build_pair(self.root)

    def invoke(self, *args: str, status: int = 0) -> str:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main([*args, "--state-dir", str(self.root)])
            except SystemExit as exc:
                code = int(str(exc.code))
        self.assertEqual(code, status, err.getvalue())
        return out.getvalue() if not status else err.getvalue()

    def view(self, *args: str) -> dict[str, Any]:
        result: dict[str, Any] = json.loads(self.invoke(*args, "--json"))
        self.assertEqual(result["schema_version"], 1)
        return result

    def test_report_001_inventory(self) -> None:
        check = Session(transition="check", created_at="2026-01-03T00:00:00+00:00")
        check.save(self.root)
        self.assertEqual(
            [s["session"] for s in self.view("sessions")["sessions"]],
            [check.session, BAD, GOOD],
        )
        self.assertIn("check", self.invoke("show", check.session))
        self.assertEqual(self.view("report", "--last")["sessions"][0]["session"], BAD)
        self.assertIn("check", self.invoke("compare", GOOD, check.session, status=1))
        self.invoke("show", "../escape", status=1)

    def test_report_002_comparison(self) -> None:
        result = self.view("compare", GOOD, BAD)
        left, right = result["first_divergence"]
        self.assertEqual((left["line"], right["line"]), (7, 7))
        self.assertEqual(right["signature"], "timeout")
        self.assertEqual(result["last_shared"][0]["line"], 6)
        text = self.invoke("compare", GOOD, BAD)
        self.assertIn(f"{BAD}.pstore/archive/incident/panic:5", text)
        self.assertIn("kernel panic", text)
        self.assertEqual(text, self.invoke("compare", GOOD, BAD))

    def test_report_003_partial(self) -> None:
        log = self.root / f"{BAD}.log"
        with log.open("a") as f:
            f.write("{")
        s = self.view("report", BAD)["sessions"][0]
        self.assertIn("9", str(s["gaps"]))
        self.assertIn("reset failed", str(s["timeline"]))
        log.unlink()
        log.symlink_to(self.root / f"{GOOD}.log")
        s = self.view("evidence", BAD)["sessions"][0]
        self.assertIn("netconsole", str(s["gaps"]))
        self.assertIn("panic", str(s["files"]))
        self.assertIn("missing", self.invoke("evidence", BAD))

    def test_report_004_kernel(self) -> None:
        s = Session().record("kernel", "available").record("preflight", "available")
        s.save(self.root)
        (self.root / s.artifacts["kernel"]).write_text(
            f"<4>[ 1.0] Kernel panic: stale\n<5>[ 2.0] {s.marker}\n<3>[ 3.0] nvme nvme0: I/O 42 timeout\n"
        )
        (self.root / s.artifacts["preflight"]).write_text(
            json.dumps(dict(session=s.session, power=dict(pm_async="1")))
        )
        data = self.view("report", s.session)["sessions"][0]
        self.assertNotIn("stale", str(data))
        self.assertEqual(data["timeline"][-1]["signature"], "timeout")
        self.assertIn("pm_async", str(data["snapshots"]))

    def test_report_005_export(self) -> None:
        dest = self.root.parent / "review.json"
        log = self.root / f"{BAD}.log"
        log.write_text(log.read_text().replace("bridge A", "private-host"))
        before = log.read_bytes()
        self.invoke("report", BAD, "--export", str(dest))
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("private-host", dest.read_text())
        self.assertNotIn(BAD, dest.read_text())
        self.assertIn("timeout", dest.read_text())
        self.invoke("report", BAD, "--export", str(log), status=1)
        self.assertEqual(before, log.read_bytes())

    def test_report_006_pstore_scope(self) -> None:
        path = self.root / f"{BAD}.pstore/archive/incident/panic"
        path.write_text("Kernel panic: stale\n" + path.read_text())
        self.assertNotIn("stale", self.invoke("report", BAD))

    def test_report_007_remote_cutoff(self) -> None:
        ids = []
        for event in ("link active", "link down"):
            s = (
                Session()
                .record("netconsole", "available")
                .record("kernel", "available")
            )
            s.save(self.root)
            ids.append(s.session)
            (self.root / s.artifacts["netconsole"]).write_text(
                json.dumps({"message": s.marker + "\nPM resume"})
            )
            (self.root / s.artifacts["kernel"]).write_text(
                s.marker + "\nPM resume\n" + event
            )
        self.assertEqual(self.view("compare", *ids)["comparison_channel"], "kernel")

    def test_report_008_budget(self) -> None:
        path = self.root / f"{BAD}.pstore/archive/incident/panic"
        path.write_text(path.read_text() + "extra\n" * 10001)
        data = self.view("report", BAD)["sessions"][0]
        self.assertEqual(len(data["timeline"]), 10000)
        self.assertIn("limit", str(data["gaps"]))

    def test_report_009_workspace(self) -> None:
        case = self.root.parent / "case"
        args = ("compare", GOOD, BAD, "--workspace", str(case))
        result = self.view(*args)
        self.assertEqual(case.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads((case / "report.json").read_text()), result)
        handoff = case / "handoff.md"
        self.assertIn(BAD, handoff.read_text())
        handoff.write_text("previous findings")
        self.invoke(*args, status=1)
        self.assertEqual(handoff.read_text(), "previous findings")


if __name__ == "__main__":
    build_pair(Path(sys.argv[1]))
