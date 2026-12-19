<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Contributing to sleeptrace

Run `make check` from this checkout on Ubuntu 24.04 with Git, Make and
ShellCheck and Python 3.12 installed. `make test` runs the offline protocol
and loopback tests with only the standard library. Use `make lint-py tc-py` with Ruff
0.12.12 and mypy 1.17.1 as in CI. Review the staged diff before sharing. The checks cover
working copies of tracked and non-ignored files, not history or release archives.

Use invented examples that reproduce the diagnostic ambiguity without copying
logs. Include a comparable healthy cycle, identify missing evidence and explain
which observation would distinguish the competing explanations. Keep real case
notes outside the checkout. See [SECURITY.md](SECURITY.md) for reporting.

For capture changes, start with a behavioral test. Use fake system boundaries
and loopback networking. Automated tests must never request real sleep, touch
host power controls or load kernel modules.

## License and provenance

Contribute only work you can distribute under GPL-2.0-only. Include the SPDX
identifier in each source file. Document the source, revision, license, required
notices and changes for any adapted material before importing it.

- The initial guides, repository tooling and metadata were written for
  sleeptrace with AI assistance. The methodology draws on a private Linux
  resume investigation. The example transcripts are synthetic.
- `COPYING` is the unmodified Free Software Foundation license text supplied
  as `/usr/share/common-licenses/GPL-2` on Debian and Ubuntu. Its own notice
  governs redistribution of the license document.
- The v1 session library and tests are original sleeptrace code written with
  AI assistance. The artifact suffixes reflect the earlier investigation.
- The receiver, SSH client and loopback tests were written for sleeptrace with
  AI assistance, using the investigation's UDP workflow as a behavioral reference.
- The generic Linux CLI, configuration, network and pstore adapters and their
  fixtures were written for sleeptrace with AI assistance. Network restoration
  and incident grouping follow lessons from the same investigation.
- The systemd templates, capture lifecycle, Bash resume helper and isolated
  tests were written for sleeptrace with AI assistance using the original
  investigation's before-sleep preparation and early resume logging approach.
- The offline reports, hardware profile interface and synthetic tests were
  written for sleeptrace with AI assistance.
