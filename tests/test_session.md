<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Session protocol tests

* [x] **V1_001** Generic capture
- Description: Construct two sessions and round-trip one through JSON.
- Expected: Distinct IDs, matching marker, generic artifacts and inert policy.

* [x] **V1_002** Untrusted inputs
- Description: Decode malformed or incompatible manifests.
- Expected: Reject unsafe IDs, wrong types, duplicates and unsupported policy.

* [x] **V1_003** Independent recovery
- Description: Resolve remote sidecars and pstore in different orders.
- Expected: Only the selected source changes; terminal results cannot regress.

* [x] **V1_004** Restart
- Description: Checkpoint, reopen and attempt a stale write.
- Expected: A private manifest retains the latest verified results.

* [x] **V1_005** Identity
- Description: Substitute a different manifest, unsafe ID or symlink.
- Expected: Reject each substitution.

* [x] **V1_006** Outcome
- Description: Record reboot before a diagnosis is known.
- Expected: Outcome stays unknown until confirmed; later contradictions fail.

* [x] **V1_007** Inventory
- Description: Try invalid evidence states and compare names after collection.
- Expected: Reject invalid inventories and preserve declared names.
