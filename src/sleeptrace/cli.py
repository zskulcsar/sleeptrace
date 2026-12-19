# SPDX-License-Identifier: GPL-2.0-only
"""Non-suspending Linux diagnostics commands."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from .capture import check, recover, recover_pending
from .config import Config
from .linux import Linux


def main(argv: list[str] | None = None) -> int:
    """Run preflight, a non-suspending marker check or session recovery."""
    parser = argparse.ArgumentParser(prog="sleeptrace", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action, help_text in [
        ("preflight", "inspect local prerequisites"),
        ("check", "verify kernel marker delivery over wired netconsole"),
        ("recover", "retry pending evidence collection"),
        ("recover-pending", "retry interrupted suspend captures from prior boots"),
    ]:
        cmd = commands.add_parser(action, help=help_text)
        cmd.add_argument(
            "--config", type=Path, default=Path("/etc/sleeptrace/capture.conf")
        )
        cmd.add_argument("--json", action="store_true")
        if action == "recover":
            cmd.add_argument("session")
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise PermissionError("Run sleeptrace as root")
        cfg = Config.load(args.config)
        system = Linux()
        if args.command == "preflight":
            cfg.remote()
            report = system.preflight(cfg)
        elif args.command == "recover-pending":
            report = {
                "sessions": [
                    json.loads(s.dumps()) for s in recover_pending(cfg, system)
                ]
            }
        else:
            result = (
                check(cfg, system)
                if args.command == "check"
                else recover(cfg, system, args.session)
            )
            report = {
                "session": result.session,
                "evidence": json.loads(result.dumps())["evidence"],
                "state_dir": str(cfg.state_dir),
            }
            if args.command == "check":
                report["marker"] = "acknowledged"
        if args.json:
            print(json.dumps(report, sort_keys=True))
        else:
            for name, value in report.items():
                print(f"{name}: {value}")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, ExceptionGroup) as exc:
        print(f"sleeptrace {args.command}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
