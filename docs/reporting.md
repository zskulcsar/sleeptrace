<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Offline reporting

Use a trusted local directory containing [v1 manifests](session-protocol.md)
and their artifacts. These commands need only read access. They never read
the capture configuration or contact a receiver. The default directory is
`/var/lib/sleeptrace`; pass `--state-dir` for a different archive.

## Try the synthetic pair

From the checkout, with Python 3.12+:

```bash
work=$(mktemp -d)
export PYTHONPATH=src
python3 tests/test_report.py "$work/archive"
good=st-00000000000000000000000000000001
bad=st-00000000000000000000000000000002
python3 -m sleeptrace.cli sessions --state-dir "$work/archive"
python3 -m sleeptrace.cli show "$bad" --state-dir "$work/archive" --json
python3 -m sleeptrace.cli evidence "$bad" --state-dir "$work/archive"
python3 -m sleeptrace.cli report --last --state-dir "$work/archive"
python3 -m sleeptrace.cli compare "$good" "$bad" --state-dir "$work/archive" \
  --workspace "$work/case" --export "$work/review.json"
```

The builder converts [run-01 and run-02](../examples/resume-pair/README.md)
to manifests and receiver JSON lines, preserving line numbers. Dates and
receiver times are placeholders. Outcomes are supplied by the example.

## Reading a report

Use `sleeptrace` in place of `python3 -m sleeptrace.cli` with the installed CLI.
All five commands support `--json` (`schema_version: 1`, `command`, `sessions`).

- `sessions` lists manifests newest first by creation time, then descending ID.
  `show ID` selects one. Invalid manifests are errors. `report --last` skips
  non-suspending checks; `report ID` can inspect a check explicitly.
- `evidence ID` adds `files` (relative names and bytes) and `gaps`. Only
  `available` channels are read. A missing local copy does not rewrite the
  manifest. Pending and missing channels remain distinct; disabled is intentional.
- `report` adds selected `snapshots` (including recorded power policy) and a
  `timeline`. Each event cites a session, artifact and one-based line (packet
  record for netconsole). Kernel seconds determine order within a session;
  untimed events follow in source order and have unknown timing. Overlapping
  sources can show the same event twice. Never count those as separate failures.
  Kernel, receiver and pstore records before the session marker are excluded.
  Inspect unmarked pstore fragments manually. Limits are 64 MiB per channel
  and 10,000 events per session. Check gaps for truncation and malformed input.
- `compare BASELINE TARGET` rejects checks. `last_shared` and `first_divergence`
  are pairs of cited events or null. It compares message text in order after
  stripping timestamps and priority, trying netconsole, kernel then pstore
  until a mismatch. A shorter matching prefix alone proves no difference.
  Ordering, dropped records and varying device names can produce differences.
  Verify comparable settings and device roles before drawing conclusions.
  Panic, I/O, reset, timeout, link, PM and oops labels are text matches only.

## Continue a case

For `report` and `compare`, `--workspace NEW_DIR` creates a mode-0700 directory
with the full private `report.json` and editable `handoff.md`. Use a persistent
private location outside the checkout for real cases. Append dated findings,
negative results and rollback checks. Give the next investigator the handoff
first. Use a new directory for each snapshot; previous notes are never replaced.

`--export NEW_FILE` writes a separate mode-0600 JSON summary in session order.
It retains outcome, transition, recovery, mitigation, evidence states, gap count
and signature labels with channel and line. It omits identifiers, timestamps,
paths, snapshots and log text. Review it manually before sharing. **Standard
output and workspace files still contain private evidence.** Nothing is sent.
