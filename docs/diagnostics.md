<!-- SPDX-License-Identifier: GPL-2.0-only -->
# From a missing journal to a testable explanation

## Establish what was observable

For captured archives, start with [offline reporting](reporting.md). Read the
last handoff first. Check `evidence` for gaps before interpreting `compare`.

Record the symptom separately from the diagnosis. A black display with a
responsive SSH session differs from an unreachable host. Losing SSH alone
doesn't establish a hang: the network device also goes to sleep. Identify
the last confirmed phase: preparation, entry, wake, device resume or userspace.

For intermittent failures, preserve ordinary successful cycles with comparable
sleep duration, peripherals, kernel, firmware and power policy. A rapid test
loop may never exercise the failing path. A device-only PM test skips actual
sleep; record it separately.

| Source | What to check | Limit |
|---|---|---|
| Journal | Previous boot, last persisted event | A lost root device can prevent later writes. |
| Netconsole | Confirm receipt of a unique kernel marker for this session before sleep | A running receiver proves little. UDP can drop or reorder messages; the NIC may resume late. |
| RAM diagnostics | Were helpers and their dependencies ready before storage disappeared? | RAM can bridge a storage outage, but ordinary tmpfs is lost on reboot. |
| pstore | Match panic fragments by session marker and incident, including archived records under `/var/lib/systemd/pstore/` | Requires a working backend such as EFI and a recordable event. A hard lockup can leave nothing. |

After reboot, recover remote and persistent records independently. Preserve
originals, including unmatched fragments. Check `/sys/fs/pstore/` if records
haven't been archived. Don't attach an incident just because it's the newest.
Mark uncertain matches and retry incomplete channels separately.

## Compare events, not just error strings

1. Map devices to their parents and roles from pre-sleep evidence. A controller
   number can change between boots. Verify which device actually hosts root.
2. Align cycles on a common phase marker. Use kernel event order within a
   boot; receiver wall time and kernel timestamps are different clocks. Check
   overlapping pstore and remote lines before counting distinct events.
3. Follow each path from parent to child. Compare a working sibling in the
   same cycle as well as the same device in a healthy cycle. Concurrent paths
   can interleave without either being faulty.
4. Work backward from the visible symptom. For example, a filesystem error
   can follow controller loss. Ask whether its upstream link ever became
   usable. Report the earliest *observed* difference; name gaps that might
   hide an earlier event. Silence after a line doesn't prove that line hung.

## Choose the next observation

Prefer an existing artifact that could contradict the leading explanation.
If two mechanisms fit, write down what each predicts before collecting more.
For example, a device held in reset and a device released but failing link
training may produce the same timeout. Compare reset release and link state
on the same timeline, if the platform exposes them.

If tracing is justified, observe existing accesses rather than invoking
firmware methods or writing registers. Verify hardware compatibility and probe
coverage first. Limit the window and targets. For a busy polling loop retain
first/last values, transitions, count, duration and missed-event counters.
Verbose logging may change scheduling enough to hide a race. Treat missing
events as inconclusive when coverage or overflow is unknown.

For an approved intervention, record the prior state, one variable to change,
stop conditions and restoration check. Compare multiple representative cycles
with the baseline, including long sleeps where relevant. Record failures and
successes as counts. A timing change can mask several mechanisms; a successful
workaround alone doesn't identify one.
