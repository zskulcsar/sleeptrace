<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Capture session protocol v1

One session describes one attempted transition. Its local manifest is the
checkpoint for recovery. Keep it separate from the receiver's `.json` file:
receiver metadata cannot decide which files to fetch or prove marker delivery.

## Try it offline

From the checkout, run `PYTHONPATH=src python3` (3.12+) and enter:

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from sleeptrace import Session

with TemporaryDirectory() as directory:
    root = Path(directory)
    attempt = Session()
    attempt.save(root)
    print(attempt.marker, attempt.pending_remote)
    # Simulate a verified netconsole transfer and a later process restart.
    attempt.record('netconsole', 'available').save(root)
    recovered = Session.load(root, attempt.session)
    assert recovered.evidence.pstore == 'pending'
    print(recovered.dumps())
```

## Wire format

`<id>.manifest.json` contains one UTF-8 JSON object. Every field in this
example is required. Reject duplicate, extra and missing fields, unknown
versions and files over 8192 bytes. Whitespace and key order are immaterial.

```json
{
  "schema_version": 1,
  "session": "st-0123456789abcdef0123456789abcdef",
  "created_at": "2026-01-01T00:00:00+00:00",
  "transition": "s2idle",
  "profile": null,
  "mitigation": "disabled",
  "outcome": "unknown",
  "recovery": "unknown",
  "evidence": {
    "receiver": "pending",
    "netconsole": "pending",
    "preflight": "pending",
    "resume": "pending",
    "fwtrace": "disabled",
    "kernel": "pending",
    "pstore": "pending"
  }
}
```

The ID is `st-` plus 32 random lowercase hex digits. The marker payload is
`sleeptrace session=<id>`. Match the complete payload after removing transport
framing. The ID is public correlation data, never a receiver ownership token.
Keep process credentials and ownership tokens outside this manifest.

`created_at` is UTC in Python `datetime.isoformat()` form. `s2idle` denotes a
sleep attempt. `check` denotes a non-suspending path test; the resume sidecar
then contains a `post-check` snapshot and the sleep outcome stays unknown.
Earlier prototype readers reject `check`. The optional `lenovo-yoga-14akp10` profile permits `runtime` or
`boot` mitigation and a `pending` firmware trace. These describe effective
settings; constructing a session does not change them on the host.

## Collection contract

`Session.artifacts` derives names from the validated ID and this fixed table.
`pending_remote` lists only the remote basenames that still need attention.

| Key | Source | Suffix |
| --- | --- | --- |
| receiver | remote | `.json` |
| netconsole | remote | `.log` |
| preflight | remote | `.preflight.log` |
| resume | remote | `.resume.log` |
| fwtrace | remote, optional | `.fwtrace.log` |
| kernel | local | `.kernel.log` |
| pstore | local, optional | `.pstore/` (incident copies) |

Set `disabled` at creation for unused optional sources. Leave transient errors,
partial transfers and uncertain pstore associations `pending`. Call `record`
only after verifying an archived copy (`available`) or establishing a final gap
(`missing`). Each call returns a new session. Both results are terminal and
idempotent. Never delete the source pstore records. This library records the
collector's decisions; it does not copy files or verify their contents.

Use `dataclasses.replace` to resolve `outcome` from `unknown` to `aborted`,
`resumed` or `failed_resume`, and `recovery` independently to `same_boot` or
`reboot`. A reboot alone says nothing about the cause or phase of failure.

## Checkpoint discipline

Use an existing trusted, private local directory. Save the manifest before
the attempted transition and after each collection result. A writer locks
the directory, checks for conflicts, syncs a mode-0600 temporary file, replaces
the manifest atomically and syncs the directory. A stale writer cannot undo
an earlier result. Reload the current manifest and reconcile before retrying.
On restart, inspect only `<id>.manifest.json` files. Treat invalid checkpoints
as errors and retain the evidence for review. Never use a remote manifest to
replace local state.
