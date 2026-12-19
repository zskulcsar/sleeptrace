<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Resume pair

These are invented, normalized event excerpts, not literal kernel output.
Both sessions use the same synthetic kernel, firmware, power policy and
topology. Both entered s2idle during ordinary use. Bridge A leads to the
root NVMe controller; bridge B leads to the data NVMe controller.

| Session | User observation | Recovered artifacts |
|---|---|---|
| run-01 | Desktop returned | [Receiver](run-01.remote.txt) |
| run-02 | Desktop never returned; rebooted | [Receiver](run-02.remote.txt), [EFI pstore](run-02.pstore.txt) |

Times are kernel seconds within each boot. The receiver saw each session's
kernel marker before sleep. No local post-resume report survived run-02.
