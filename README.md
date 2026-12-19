<!-- SPDX-License-Identifier: GPL-2.0-only -->
# sleeptrace

A Linux suspend/resume flight recorder for capturing, recovering, and diagnosing
power-state failures, even when normal system logs are lost.

**Investigation prototype.** This checkout contains the Python 3.12+
[session protocol](docs/session-protocol.md), an [SSH receiver and collector](docs/remote.md), a diagnostic workflow and
synthetic evidence. The [Linux CLI](docs/linux-capture.md) supports `preflight`,
`check`, `recover` and `recover-pending`. These commands never request sleep.
The [automatic suspend integration](docs/automatic-suspend.md) is an inert
systemd prototype; the wheel does not activate it. The first target
is s2idle on Ubuntu 24.04 x86-64 with a wired netconsole receiver.
Generic capture requires no hardware profile. The [profile interface](docs/profiles.md)
is available for development; this build ships no device implementation.

## Try an investigation offline

Use [offline reporting](docs/reporting.md) to list sessions, inspect evidence,
compare timelines and save a private handoff. The walkthrough builds a local
archive from the synthetic example using Python 3.12+.

Read the [diagnostic guide](docs/diagnostics.md) and compare the two sessions
in [resume-pair](examples/resume-pair/README.md). No hardware changes, root
access or language model are needed. To try it with an agent, start a fresh
session in this checkout, point it at [AGENTS.md](AGENTS.md) and ask:

> Investigate the failed resume in `examples/resume-pair/` and recommend the next step.

For real cases, keep evidence and a copy of the [handoff template](docs/handoff.md)
in a private directory outside this checkout. Review what your agent sends to
its provider before granting access to logs.

## Contributing

See [development and provenance](CONTRIBUTING.md) and [private reporting](SECURITY.md).
sleeptrace is licensed under the [GNU GPL version 2 only](COPYING).
