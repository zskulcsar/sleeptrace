<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Remote capture and recovery

Run `make test TEST_ARGS='-k remote'` from the checkout on Ubuntu 24.04.
The integration test stages the real receiver through a local replacement for
SSH, sends loopback UDP, then reconstructs the client to recover evidence.
It uses temporary credentials and synthetic datagrams. It does not exercise
an SSH server, kernel netconsole or hardware suspend.

## Deployment contract

Use a dedicated unprivileged Linux receiver account with no unrelated access
or interactive use. It must be able to run `/usr/bin/python3` (3.12+) via
SSH and keep a detached process alive after logout. Restrict forwarding and
PTYs. Create a private, account-owned capture directory (0700). Allow UDP
from the configured wired IPv4 source and port on the trusted LAN. Netconsole
datagrams are plaintext and unauthenticated; filtering is not authentication.

On the client use an existing private state directory (0700), a dedicated
noninteractive key (0600) and a separate known-hosts file containing a host
key verified out of band. Use absolute, non-symlink paths owned by the caller.
OpenSSH runs in batch mode without agent or host configuration. Each command
stages receiver source v1 over stdin, followed by a JSON request and optional
binary payload. No receiver package, SCP or permanent daemon is required.

## Library lifecycle

The following shows integration points, including the kernel marker emitter
that the caller must supply. `port` on `Remote` is SSH; `udp_port` on the
recording is the receiver's UDP port. `source` is `(client_ipv4, source_port)`.

```python
from sleeptrace import Remote, Session

def capture(settings, udp_port, source, lifetime, snapshot, emit_kernel_marker):
    remote = Remote(**settings)  # host, port, user, key, known_hosts, directory, state
    session = Session()
    with remote.recording(session, udp_port, source, lifetime):
        remote.upload(session, 'preflight', snapshot)
        emit_kernel_marker(session.marker)
        remote.wait_marker(session)
        # Only now is this capture path verified for the caller.
    return remote.collect(session.session)
```

Supply `Path` objects for files and directories. Choose a lifetime (1–86400
seconds) covering the whole observation, including sleep. Each accepted packet
becomes one JSON line with UTC `received_at` and `message` (UTF-8, invalid bytes
replaced). The marker must fill one datagram, allowing a standard printk
priority, monotonic timestamp and trailing newline. Only the live process can
acknowledge it, after syncing the log. Metadata alone cannot authorize sleep.
The marker verifies delivery at that instant; it cannot rule out later loss.

## After a disconnect or reboot

Keep the local manifest and private `<id>.owner` file together. The latter
contains a random credential; exclude it from reports. Reconstruct `Remote`
with the same settings and call `remote.collect(id)`. It confirms shutdown
first. The process checks the secret, session, PID, start ticks and executable
identity over a local Linux control socket and stops itself. If SSH is lost,
the receiver expires independently. A failed launch with an ambiguous SSH
result may have left a live receiver: retry `stop` with the saved session or
wait for expiry. Use a new ID for each new attempt.

`stopped`, `expired` and `full` are final receiver states. `full` means the
64 MiB log limit was reached; `expired` means its lifetime elapsed. Either can
leave a gap. If terminal state cannot be established, preserve the remote
files and investigate rather than treating a live log as complete.

The collector derives filenames from the [local manifest](session-protocol.md),
verifies transfer digests, publishes private files without overwriting differing
evidence, and checkpoints each success. Transfers are in memory, up to 64 MiB
per artifact. Upload `resume` and, if declared, `fwtrace` like `preflight`.
Absent files stay pending. On transfer errors the collector tries remaining
files, then raises an `ExceptionGroup`. Retry `collect` to retrieve only pending
items. Neither local pstore state nor remote originals are cleared.
