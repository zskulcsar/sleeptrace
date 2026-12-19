# SPDX-License-Identifier: GPL-2.0-only
"""Offline v1 reports from a trusted local archive. Never interpret log text as commands."""

from dataclasses import asdict
from datetime import datetime
from io import BytesIO
import json
import os
from pathlib import Path
import re
from typing import Any, TypedDict

from .receiver import MAX_BYTES, read_file
from .session import Session

Row = dict[str, Any]
_LIMIT = 10000


class _Event(TypedDict):
    session: str
    channel: str
    artifact: str
    line: int
    seconds: float | None
    message: str
    signature: str | None


_STAMP = re.compile(
    r"^(?:<\d+>)?\s*(?:\[\s*(\d{1,12}\.\d{1,9})\]|(\d{1,12}\.\d{1,9})\s)\s*"
)
_SIGNS = [
    (name, re.compile(pattern, re.I))
    for name, pattern in [
        ("panic", r"kernel panic"),
        ("io_error", r"I/O error"),
        ("reset_failed", r"reset failed|failed to reset"),
        ("timeout", r"\b(?:timeout|timed out)\b"),
        ("link_down", r"link (?:is )?down"),
        ("pm_failure", r"failed to (?:suspend|resume)|PM:.*failed"),
        ("oops", r"\bOops:|\bBUG:"),
    ]
]


def _select(
    root: Path, sid: str | None, other: str | None, command: str
) -> list[Session]:
    if sid is not None:
        items = [Session.load(root, sid)]
        if other is not None:
            items.append(Session.load(root, other))
            if any(s.transition == "check" for s in items):
                raise ValueError("Cannot compare a non-sleep check")
        return items
    suffix = ".manifest.json"
    items = [
        Session.load(root, p.name.removesuffix(suffix))
        for p in root.iterdir()
        if p.name.endswith(suffix)
    ]
    items.sort(
        key=lambda s: (datetime.fromisoformat(s.created_at), s.session), reverse=True
    )
    if command == "sessions":
        return items
    for s in items:
        if s.transition == "s2idle":
            return [s]
    raise ValueError("No sleep attempts in archive")


def _events(
    s: Session, key: str, name: str, data: bytes, gaps: list[str], budget: int
) -> list[_Event]:
    events: list[_Event] = []
    anchored = key == "fwtrace"
    for line, raw in enumerate(BytesIO(data), 1):
        message = raw.decode("utf8", "replace")
        if key == "netconsole":
            try:
                packet = json.loads(message)
                if not isinstance(packet, dict) or not isinstance(
                    packet.get("message"), str
                ):
                    raise ValueError
                message = packet["message"]
            except (ValueError, RecursionError):
                gaps.append(f"{name}:{line} invalid packet")
                if len(gaps) > 100:
                    gaps.append(f"{name}: too many errors; truncated")
                    break
                continue
        for text in message.splitlines():
            stamp = _STAMP.match(text)
            body = (
                text[stamp.end() :].strip()
                if stamp
                else re.sub(r"^<\d+>", "", text).strip()
            )
            if body == s.marker:
                anchored = True
                continue
            if not anchored or not body:
                continue
            seconds = float(stamp[1] or stamp[2]) if stamp else None
            signature = next(
                (label for label, pattern in _SIGNS if pattern.search(body)), None
            )
            events.append(
                _Event(
                    session=s.session,
                    channel=key,
                    artifact=name,
                    line=line,
                    seconds=seconds,
                    message=body,
                    signature=signature,
                )
            )
            if len(events) >= budget:
                gaps.append(f"{name}: event limit reached")
                return events
    if not anchored:
        gaps.append(f"{name}: no session marker; excluded")
    return events


def _inspect(root: Path, s: Session, analyze: bool) -> Row:
    row = asdict(s)
    files: dict[str, int] = {}
    gaps: list[str] = []
    timeline: list[_Event] = []
    snapshots: list[Row] = []
    row.update(files=files, gaps=gaps)
    for key, name in s.artifacts.items():
        state = row["evidence"][key]
        if state != "available":
            gaps.append(f"{key}: {state}")
            continue
        path = root / name
        if key == "pstore":
            if path.is_symlink() or not path.is_dir():
                gaps.append("pstore: archive unavailable")
                continue
            paths = sorted(
                p for p in path.rglob("*") if p.is_symlink() or not p.is_dir()
            )
            if not paths:
                gaps.append("pstore: empty archive")
        else:
            paths = [path]
        remaining = MAX_BYTES
        for item in paths:
            relative = str(item.relative_to(root))
            try:
                data = read_file(item, remaining)
                remaining -= len(data)
                files[relative] = len(data)
                if not data:
                    gaps.append(f"{relative}: empty")
                elif not analyze or key == "receiver":
                    continue
                elif key in ("preflight", "resume"):
                    snapshot = json.loads(data)
                    if (
                        not isinstance(snapshot, dict)
                        or snapshot.get("session") != s.session
                    ):
                        raise ValueError
                    snapshots.append(
                        dict(
                            artifact=relative,
                            line=1,
                            **{
                                k: snapshot[k]
                                for k in (
                                    "session",
                                    "phase",
                                    "kernel",
                                    "power",
                                    "delegate_status",
                                    "early_resume",
                                    "profile_data",
                                    "profile_error",
                                )
                                if k in snapshot
                            },
                        )
                    )
                elif len(timeline) < _LIMIT:
                    timeline.extend(
                        _events(s, key, relative, data, gaps, _LIMIT - len(timeline))
                    )
                else:
                    gaps.append(f"{relative}: timeline limit reached")
            except (OSError, ValueError, RecursionError):
                gaps.append(f"{key}: {relative} unreadable or invalid")
    if analyze:
        timeline.sort(key=lambda e: (e["seconds"] is None, e["seconds"] or 0.0))
        row.update(timeline=timeline, snapshots=snapshots)
    return row


def _compare(rows: list[Row]) -> Row:
    result: Row = dict(last_shared=None, first_divergence=None)
    for source in ("netconsole", "kernel", "pstore"):
        streams = [
            [e for e in row["timeline"] if e["channel"] == source] for row in rows
        ]
        if all(streams):
            shared = None
            for pair in zip(*streams):
                if pair[0]["message"] != pair[1]["message"]:
                    return dict(
                        comparison_channel=source,
                        last_shared=shared,
                        first_divergence=pair,
                    )
                shared = pair
            if result["last_shared"] is None:
                result.update(comparison_channel=source, last_shared=shared)
    return result


def _export(path: Path, rows: list[Row]) -> None:
    # Only validated enums and generated labels; no arbitrary captured strings.
    summaries = []
    for row in rows:
        summary = {
            key: row[key]
            for key in ("transition", "outcome", "recovery", "mitigation", "evidence")
        }
        summary["signatures"] = [
            {k: e[k] for k in ("channel", "line", "signature")}
            for e in row["timeline"]
            if e["signature"]
        ]
        summary["gap_count"] = len(row["gaps"])
        summaries.append(summary)
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
    ) as stream:
        json.dump(
            dict(schema_version=1, manual_review=True, sessions=summaries),
            stream,
            indent=2,
        )


def _cite(event: _Event) -> str:
    return f"{event['artifact']}:{event['line']} [{event['seconds']}] {event['message']} ({event['signature'] or 'event'})"


def _text(report: Row) -> str:
    lines = [f"{report['command']} — {len(report['sessions'])} session(s)"]
    for key in ("last_shared", "first_divergence"):
        if key in report:
            lines.append(
                key.replace("_", " ")
                + ": "
                + (" vs ".join(map(_cite, report[key])) if report[key] else "unknown")
            )
    for s in report["sessions"]:
        lines.append(
            f"{s['created_at']} {s['session']} {s['transition']} {s['outcome']} recovery={s['recovery']} profile={s['profile'] or 'generic'} mitigation={s['mitigation']}"
        )
        lines.append("  " + " ".join(f"{k}={v}" for k, v in s["evidence"].items()))
        lines.extend(
            f"  {name}: {size} bytes" for name, size in s.get("files", {}).items()
        )
        lines.extend(f"  gap: {gap}" for gap in s.get("gaps", []))
        lines.extend(
            json.dumps(record, sort_keys=True) for record in s.get("snapshots", [])
        )
        lines.extend(_cite(event) for event in s.get("timeline", []))
    return "\n".join(
        "".join(c if c.isprintable() else ascii(c)[1:-1] for c in line)
        for line in lines
    )


def render(
    root: Path,
    command: str,
    sid: str | None,
    other: str | None,
    as_json: bool,
    export: Path | None,
    workspace: Path | None,
) -> str:
    """Render local evidence, optionally creating a separate review summary."""
    selected = _select(root, sid, other, command)
    rows = [
        asdict(s)
        if command in ("sessions", "show")
        else _inspect(root, s, command != "evidence")
        for s in selected
    ]
    report: Row = dict(schema_version=1, command=command, sessions=rows)
    if command == "compare":
        report.update(_compare(rows))
    encoded = json.dumps(report, sort_keys=True)
    if workspace:
        workspace.mkdir(mode=0o700)
        ids = ", ".join(s.session for s in selected)
        handoff = f"""# Investigation handoff: {ids}

Private baseline: report.json. Append dated findings; preserve prior entries.

- Symptoms, environment and recovery:
- Active changes, original values and verified rollback:
- Evidence gaps and first observed divergence (artifact:line):
- Alternatives, contradictory evidence and negative results:
- Uncertainty, next observation, predictions, stop condition and approval:
"""
        for name, content in [("report.json", encoded + "\n"), ("handoff.md", handoff)]:
            with os.fdopen(
                os.open(workspace / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                "w",
            ) as file:
                file.write(content)
    if export:
        _export(export, rows)
    return encoded if as_json else _text(report)
