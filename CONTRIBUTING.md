<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Contributing to sleeptrace

Run `make check` from this checkout on Ubuntu 24.04 with Git, Make and
ShellCheck installed. Review the staged diff before sharing. The checks cover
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
