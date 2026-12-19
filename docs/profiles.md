<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Hardware profile contract

Omit `profile` in `capture.conf` for generic operation. Selection is explicit:
`profile=<id>` must match a known [session protocol](session-protocol.md) ID
and a reviewed implementation in `PROFILES`. The registry is currently empty.
The parser recognizes `lenovo-yoga-14akp10` but capture rejects it as unavailable.
Configuration cannot name executable files or Python modules.

## Implementing a profile

Subclass [Profile](../src/sleeptrace/profile.py). One instance serves one
operation. Resolve platform files relative to `self.root` so fixtures can
exercise the implementation without accessing the host. Keep construction,
detection and preflight read-only. Raise an exception on failure.

| Hook | Responsibility |
| --- | --- |
| `profile_detect()` | Return `True` only for verified hardware. Default: reject. |
| `profile_preflight()` | Check prerequisites and compatibility. |
| `profile_arm(session)` | Start owned instrumentation after receiver marker acknowledgement. |
| `profile_before_suspend(session)` | Prepare reversible state before the boot checkpoint and delegation. |
| `profile_after_resume(session, status)` | Observe a returned delegate, including nonzero status. |
| `profile_collect(session)` | Return a small JSON dictionary for the private resume snapshot. |
| `profile_disarm()` | Stop owned instrumentation, including a partial arm. |
| `profile_cleanup()` | Restore remaining changes using saved original values. |

Only detection is required for a read-only profile. Other inherited hooks do
nothing; collection returns an empty dictionary. Every mutation requires a
matching teardown action. Record ownership and prior values before changing
anything. The core registers both teardown hooks before arming, calls disarm
before cleanup and retries each failed teardown once. Both must tolerate
partial setup and repeated calls. No hook may request sleep.

`preflight` and `check` run only the first two hooks. Incompatible hardware
blocks capture before network preparation. Recovery and offline reports use
the manifest and archived artifacts without instantiating a profile.

## Interpreting a session

The session records the selected ID. The Python return hooks run after the
[early Bash diagnostics](automatic-suspend.md), while netconsole is active.
They receive the original session and run before persistent outcome updates.
An interruption or storage outage can prevent hooks and teardown from running.

After a normal return, inspect `profile_data` and `profile_error` in the
resume snapshot or offline report. The latter names the first failing hook,
including a teardown that succeeded on retry. A failed after-resume hook skips
profile collection. The core still attempts generic collection and preserves
the delegate result. A nonzero delegate status takes precedence over a profile
error; otherwise the profile error propagates after collection. Check warnings
and verify restoration before another attempt.

Run `make test TEST_ARGS='-k profile_'` for the synthetic lifecycle tests.
