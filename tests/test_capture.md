<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Generic Linux capture tests

* [x] **LINUX_001** Configuration
- Description: Parse the example and malformed literals, networks and duplicate keys.
- Expected: Only canonical supported settings pass.
* [x] **LINUX_002** File trust
- Description: Read unsafe, symlinked and private configuration files.
- Expected: Only a safely permissioned root-owned regular file is accepted.
* [x] **LINUX_003** Platform
- Description: Vary the OS release, PM settings and wired interface in a fixture.
- Expected: Reject unsupported configurations without emitting messages.
* [x] **LINUX_004** Rollback
- Description: Encounter a gateway after temporary network setup.
- Expected: Reject the route and undo all additions in reverse order.
* [x] **LINUX_005** Marker timeout
- Description: Fail while a target is active.
- Expected: Restore console settings and remove only the owned target.
* [x] **LINUX_006** End-to-end check
- Description: Relay a simulated printk write over real UDP using a local SSH stand-in.
- Expected: Collect the marked log and snapshots as a non-sleep session.
* [x] **LINUX_007** Contention
- Description: Start another check while holding the lock.
- Expected: Block before launching a receiver.
* [x] **LINUX_008** Archive recovery
- Description: Match a multi-fragment incident when credentials are unavailable.
- Expected: Preserve the original, verify copies and leave remote items pending.
* [x] **LINUX_009** Live recovery
- Description: Present ambiguous, unrelated and finally matching records.
- Expected: Only the unique exact match resolves pstore.
* [x] **LINUX_010** CLI
- Description: Run preflight against valid and unsupported fixture modes.
- Expected: JSON on success, a diagnostic and nonzero status on failure.
* [x] **LINUX_011** Private evidence
- Description: Attempt recovery in a public directory.
- Expected: Reject before reading a manifest.
* [x] **LINUX_012** Partial setup
- Description: Fail adding a host route on an IPv6-only link.
- Expected: Undo only the IPv4 address and link changes that succeeded.
