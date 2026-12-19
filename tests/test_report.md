<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Offline reports

* [x] **REPORT_001** Selection
- Description: Add a newer check to the synthetic sleep pair.
- Expected: List all, skip checks for latest sleep, reject check comparisons and invalid IDs.
* [x] **REPORT_002** Cited comparison
- Description: Compare the converted synthetic timelines twice.
- Expected: Stable output cites the shared event, first mismatch and independent panic.
* [x] **REPORT_003** Partial evidence
- Description: Truncate a receiver record then replace the file with a symlink.
- Expected: Flag gaps while retaining valid records and independent pstore inventory.
* [x] **REPORT_004** Kernel scope
- Description: Supply a power snapshot and a kernel buffer spanning the marker.
- Expected: Show power settings and the new timeout, excluding stale panic text.
* [x] **REPORT_005** Review copy
- Description: Export an archive containing a private hostname and attempt overwrite.
- Expected: Exclusive private summary omits identifiers and retains the signature.
* [x] **REPORT_006** Pstore scope
- Description: Insert a panic before the incident marker.
- Expected: Exclude the unrelated panic.
* [x] **REPORT_007** Short receiver prefix
- Description: Supply identical remote prefixes with divergent kernel tails.
- Expected: Use the kernel evidence for comparison.
* [x] **REPORT_008** Combined budget
- Description: Extend pstore beyond the session event limit.
- Expected: Report truncation and bound the combined timeline.
* [x] **REPORT_009** Handoff
- Description: Create a private comparison workspace and retry after editing notes.
- Expected: Match the CLI JSON and refuse to replace existing work.
