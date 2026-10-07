# Stage 3 acceptance: completeness and the fault suite

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `report` means: `auditd completeness --tenant $TENANT`. `findings` means: `auditd findings --tenant $TENANT`.
- The lab's grace period and silence window are five seconds each. After a run, wait ten seconds before reading findings.
- `audit-sample load` alternates `sample.action`, which is fail-closed, and `sample.view`, which is fail-open. `--count 400` is 200 of each.
- `audit-sample account --ledger <file>` compares the emitter's own ledger with the verified evidence log. It waits up to 30 seconds for events still on their way.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `audit-sample load --count 400 --instance clean --ledger clean.ledger` | `sample.action (fail-closed): issued 200, recorded 200, not recorded 0` and `sample.view (fail-open): issued 200, handed off 200, dropped 0` |
| 2 | `audit-sample account --ledger clean.ledger` | Both rows show issued 200, sealed 200, and 0 in every other column. `the accounting identity holds` |
| 3 | `report` | Under `emitter clean`: `state quiet`; `sample.action` and `sample.view` each show seen 200, issued 200, missing 0, complete through 200. Last line: `every sequence is complete` |
| 4 | Start a load and kill ingest halfway: `audit-sample load --count 600 --instance halfway --ledger halfway.ledger &` then `sleep 1; ./ctl.sh ingest kill; sleep 2; ./ctl.sh ingest start; wait` | `ingest: killed`, `ingest: started`. The load ends with `recorded 300, not recorded 0`: the emitter never noticed |
| 5 | `audit-sample account --ledger halfway.ledger` | issued 300, sealed 300, unaccounted 0 for both classes. `the accounting identity holds` |
| 6 | `audit-sample load --count 100 --withhold 41-45 --instance lossy --ledger lossy.ledger` | `deliberately lost: sample.action 41-45` |
| 7 | Wait five seconds. `report \| grep -A8 "emitter lossy"` | `sample.action` shows seen 45, issued 50, missing 5, complete through 40. A line says `sample.action 41-45 (5) MISSING, nothing accounts for it` |
| 8 | Wait ten seconds. `findings` | One line: `loss  5 events of sample.action from lossy, sequence 41 to 45, never arrived and nothing accounts for them  [open]` |
| 9 | `audit-sample account --ledger lossy.ledger` | `5 numbers are unaccounted for, all deliberately withheld by this run (41-45). The service should raise a loss finding.` The identity holds, because the loss was on purpose |
| 10 | `audit-sample load --count 100 --refuse 21-25 --instance spoiled --ledger spoiled.ledger`. Wait five seconds. `report \| grep -A12 "emitter spoiled"` | `sample.view` shows refused 5, missing 0. Five lines say `sample.view 2N refused: invalid_extension` |
| 11 | Wait ten seconds. `findings \| grep spoiled` | Nothing: a refused event is accounted for, so it is not a loss |
| 12 | Stop the collector during a load: `audit-sample load --count 600 --instance outage --ledger outage.ledger &` then `sleep 1; ./ctl.sh collector kill; sleep 1; ./ctl.sh collector start; wait` | The load ends with some `not recorded` and some `dropped`, both above 0. While the collector is away each emit fails at once, so the load runs through quickly |
| 13 | `audit-sample account --ledger outage.ledger`. Wait five seconds. `report \| grep -A8 "emitter outage"` | The identity holds: `dropped` is above 0 and `unaccounted` is 0 for `sample.action`. The report shows lines such as `sample.action 31-58 (28) dropped: collector_unavailable` and missing 0 |
| 14 | A clean stop and a kill: `audit-sample load --count 40 --instance polite` then `audit-sample load --count 100000 --rate 100 --instance rude & sleep 2; kill -9 $!` | The first ends normally |
| 15 | Wait ten seconds. `report \| grep -E "emitter (polite\|rude)"` | `emitter polite ... state quiet` and `emitter rude ... state silent` |
| 16 | `findings \| grep silent` | One line: `silent_emitter  rude stopped reporting with no final heartbeat`. Nothing for `polite` |
| 17 | `./fault-suite.sh` | Eight lines, each ending `holds`. Last line: `fault suite: the identity holds for all 8 faults`. About two minutes |
| 18 | `audit-verify --tenant $TENANT` | `verification passed` |
| 19 | `./down.sh` | `lab: nothing left` |

**Not shown in the lab**

- *Killing the sealer alone, and a database outage.* The lab runs ingest and the sealer as one process on SQLite. `TestFaultKillSealer` and `TestFaultDatabaseOutage` run both against separate processes and PostgreSQL: events are accepted throughout, sealing pauses and catches up, and the identity holds.
- *The one accepted loss.* Fail-open events not yet handed off when a process is killed are gone without trace. The account for a killed run says so in words when it happens. It never applies to a fail-closed class.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
