<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Automatic capture around systemd suspend

The [suspend drop-in](../systemd/systemd-suspend.service.d/90-sleeptrace.conf)
and [recovery service](../systemd/sleeptrace-recover.service) are source
templates. They assume the package is available to `/usr/bin/python3 -I`.
Installation, activation, conflict detection and rollback are deferred. The
templates have only been exercised with synthetic system boundaries and unit
syntax checks. Do not layer the drop-in over another suspend wrapper.

## One sleep request

The private adapter requires PID 1 as its parent, a systemd invocation ID and
the unified `systemd-suspend.service` cgroup. It checks the stock executable's
path, owner, permissions, ELF header and installed dpkg checksum. It holds the
open executable descriptor through capture preparation. No public command
requests sleep or accepts an executable override.

The wrapper holds the same nonblocking lock as `check`. It verifies the local
platform, prepares the wired route, starts the bounded receiver, uploads a
preflight snapshot and waits for the live receiver to confirm the kernel
marker. A preparation failure blocks sleep. Network and console changes are
scoped to the attempt. The receiver lifetime must cover the entire sleep.

After acknowledgement, `<id>.boot` durably records the initiating boot ID.
Treat this file and `<id>.owner` as private operational state. The preloaded
Bash helper calls the pinned executable once with `suspend`. It keeps the
netconsole target enabled while writing the return code and selected PM
values to the preopened kernel log and `/run/sleeptrace/<id>.ram.log` using
shell builtins. The waiting Python parent then resumes collection. A local
kernel snapshot is attempted after a persistent manifest write succeeds.
The resume sidecar includes `early_resume` and `delegate_status` and is saved
locally before SSH upload.

The RAM path is best effort: it needs the delegate to return, usable resident
interpreter/library pages and responsive kernel interfaces. The helper does
not pin all memory. A panic or hard reset can prevent cleanup and erase tmpfs.
Use netconsole and independent pstore evidence for those failures.

## Interpreting the result

- `resumed` means the delegate returned zero. Check the kernel timeline to
  establish whether the hardware entered the intended state.
- `aborted` can indicate a blocked preparation or nonzero delegate status.
  Inspect `delegate_status` when available. A collection error after a
  successful return does not rewrite the sleep result.
- A returned delegate resolves the panic-only pstore slot as `missing` when
  enabled. An interrupted attempt retains its pending slot across reboot.
- `recover-pending` scans prior-boot checkpoints after network and pstore
  startup. It skips the current boot and checks pstore independently of SSH.
  An interruption across boots leaves `outcome` unknown; recovery alone cannot
  diagnose a resume failure. Never substitute the new boot's kernel buffer.
  Unresolved remote sidecars or pstore records remain pending for retry.

## Development checks

Run `make test TEST_ARGS='-k sleep_'` and `make verify-units` on Ubuntu
24.04. Tests use temporary files, fake delegates, loopback UDP and a local
SSH stand-in. `systemd-analyze verify` reads templates from this checkout.
