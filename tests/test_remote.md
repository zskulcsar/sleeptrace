<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Remote capture tests

* [x] **REMOTE_001** UDP filtering and expiry
- Description: Send wrong-address, wrong-port, malformed and valid markers.
- Expected: Only the configured sender is logged; only a complete framed marker is acknowledged. Capture expires.

* [x] **REMOTE_002** Receiver ownership
- Description: Alter the secret, session, PID, start ticks, executable and saved marker flag.
- Expected: The live receiver refuses mismatched shutdowns, reports its own marker state and releases the port on verified stop.

* [x] **REMOTE_003** End-to-end restart
- Description: Stage via fake SSH, capture real UDP, recreate the client and transfer binary sidecars.
- Expected: Exact trace bytes, independent pstore status and retry of the late resume log.

* [x] **REMOTE_004** Interrupted fetch
- Description: Truncate one response after the receiver computes its digest.
- Expected: No partial publication, later artifacts saved, retry resolves the single pending item.

* [x] **REMOTE_005** Configuration boundaries
- Description: Supply an undeclared trace, wildcard source and symlinked credential.
- Expected: Reject them before creating ownership state.

* [x] **REMOTE_006** Failed marker cleanup
- Description: Let a marker check time out inside a recording context.
- Expected: Propagate the failure, stop the process and release its UDP port.
