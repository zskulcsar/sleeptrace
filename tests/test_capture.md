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

## Automatic suspend integration

* [x] **SLEEP_001** One successful delegation
- Description: Drive the full loopback workflow around a fake successful delegate.
- Expected: Checkpoint before the single invocation, collect early diagnostics and restore targets.
* [x] **SLEEP_002** Capture gates
- Description: Contend for the lock or fail network setup, receiver startup, snapshot or marker.
- Expected: Zero delegations and no leaked target or boot checkpoint.
* [x] **SLEEP_003** Delegate error
- Description: Return a nonzero status from the fake delegate.
- Expected: Preserve failure status, collect evidence, restore console state and never retry sleep.
* [x] **SLEEP_004** Preloaded reporting
- Description: Remove the helper and fake delegate during execution in a temporary tree.
- Expected: Record status and PM readings via preopened files without rereading either executable.
* [x] **SLEEP_005** Private entry point
- Description: Check the live invocation guard from a test process.
- Expected: Reject the caller before accessing the real delegate.
* [x] **SLEEP_006** Reboot recovery
- Description: Interrupt delegation, simulate another boot and remove SSH credentials temporarily.
- Expected: Recover pstore independently, then remote evidence, without inferring a failure.
* [x] **SLEEP_007** Management isolation
- Description: Run all four management commands against the synthetic platform.
- Expected: No call to the sleep bridge.
* [x] **SLEEP_008** Lost upload
- Description: Lose SSH after a confirmed return and retry on a later boot.
- Expected: Retain the local sidecar, recover other artifacts and preserve the same-boot result.
* [x] **SLEEP_009** Package file consistency
- Description: Check a temporary descriptor against matching, ambiguous and stale package records.
- Expected: Accept only one matching systemd-sleep checksum.

## Hardware profile contract

* [x] **PROFILE_001** Explicit selection
- Description: Parse absent, reserved, duplicate and unsafe profile values.
- Expected: Default to generic capture and reject unavailable implementations before receiver startup.
* [x] **PROFILE_002** Compatibility gates
- Description: Exercise identity and prerequisite checks on a synthetic platform.
- Expected: Reject mismatches before delegation and report a compatible profile without arming during checks.
* [x] **PROFILE_003** Successful cycle
- Description: Prepare temporary profile state after the marker and collect diagnostics on return.
- Expected: Preserve the manifest identity and resume diagnostics, then restore the fixture.
* [x] **PROFILE_004** Partial mutations
- Description: Fail each of six hooks in turn and repeat teardown after restoration.
- Expected: Block early delegation, preserve returned outcomes and evidence, and leave no owned state.
* [x] **PROFILE_005** Delegate failure
- Description: Combine a nonzero delegate return with interrupted disarm.
- Expected: Preserve the delegate status and show both diagnostics and the teardown error in reports.
