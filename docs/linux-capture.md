<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Verify the Linux capture path

The first hardware check answers one question: can a message written to the
kernel log reach the configured wired receiver and be retrieved? It does not
test delivery during suspend or activate automatic capture.

## Setup

Use Ubuntu 24.04 x86-64 with s2idle selected, PM tests disabled, iproute2,
OpenSSH, `/dev/kmsg`, and an already available dynamic netconsole configfs
directory at `/sys/kernel/config/netconsole`. The tool does not load modules.
Use the [dedicated SSH receiver setup](remote.md) on the same trusted wired
IPv4 network. Netconsole can send unrelated kernel messages in plaintext.

Install a reviewed build in a root-controlled Python 3.12 environment. For
development, `PYTHONPATH=src python3 -m sleeptrace.cli --help` and
`make test TEST_ARGS='-k linux'` work from the checkout without privileges.

Adapt [capture.conf.example](../config/capture.conf.example) outside the
checkout. The addresses are documentation examples. Install the configuration
as `/etc/sleeptrace/capture.conf` owned by root, mode 0600. Use root-controlled
absolute paths without symlinks. Create `state_dir` on persistent local storage
with mode 0700 and `remote_dir` on the receiver with mode 0700 owned by the
receiver account. Pin the receiver's verified host key in `known_hosts`.

All example keys are mandatory. Omit the optional [profile](profiles.md) key
for generic capture. Use literal ASCII `key=value`, one per line, no
quoting or expansion. Use `#` at the beginning of a comment line. `source`
includes the prefix length. Ports are decimal 1–65535. `receiver_lifetime`
is in seconds (1–86400); `marker_timeout` is 1–60 seconds within that lifetime.
Allow enough receiver lifetime for SSH startup and both snapshots.

- `network=existing` requires the configured address, active interface and
  direct route. Start here.
- `network=temporary` is for an administrator-verified, dedicated link. It
  can bring up an unaddressed link, add the specified source and add a missing
  host route. Use a reserved address and avoid competing network managers.
  Existing NetworkManager profiles are never edited.
- `pstore=true` enables searching for persistent evidence during recovery.
  `false` skips the search. Directory visibility alone cannot prove persistence.

## Commands

```sh
sudo sleeptrace preflight --json
sudo sleeptrace check --json
sudo sleeptrace recover SESSION_ID --json
sudo sleeptrace recover-pending --json
```

Each accepts `--config /absolute/path` and works without `--json`. Replace
`SESSION_ID` with the `st-…` identifier of an existing local manifest.

`preflight` checks local prerequisites and credential permissions without
contacting the receiver. `check` takes an exclusive lock, verifies the route,
starts the receiver, and uses the neighbour entry populated by SSH. It creates
a unique configfs target, temporarily raises the global console level to 6 if
needed, writes a notice to `/dev/kmsg`, and requires a live acknowledgement.
The target and console level are restored before collection. Network changes
are undone in reverse order on exit, including exceptions. Keep the host awake
during the check; process termination or power loss can interrupt cleanup.

On success, look for `marker: acknowledged` and the session ID. The preflight
and post-check snapshots record PM settings, suspend counters and PCI power
state. No local kernel dump or pstore event is expected for a check. A failure
returns nonzero. Find interrupted attempts under `state_dir/*.manifest.json`.
If the marker times out, verify the interface, source port, receiver firewall
and console output. Receiver metadata alone is insufficient.

`recover` checks pending pstore evidence before retrying the remote collector.
It searches `/var/lib/systemd/pstore` and `/sys/fs/pstore` for an exact session
marker. It copies matching incident directories or individually marked flat
records to `<id>.pstore/`, verifies the bytes and leaves originals intact.
Unmarked and ambiguous incidents stay unresolved. A remote error can return
nonzero even when local recovery succeeded. Inspect the manifest and retry;
`pending` means evidence is still outstanding, even on a zero exit code.
`recover-pending` processes [automatic suspend checkpoints](automatic-suspend.md)
from previous boots. Use `recover SESSION_ID` for a single session or a check.
