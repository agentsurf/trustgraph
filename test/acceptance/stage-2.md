# Stage 2 acceptance: collector and SDKs

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D: `./down.sh`, `./preflight.sh`, `./up.sh`, `./seed.sh`, `source lab.env`, `./smoke.sh`. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `./ctl.sh` takes one of the lab's two programs away and brings it back: `./ctl.sh ingest stop`, `./ctl.sh collector kill`, and so on. `kill` is `kill -9`.
- `count` below means: `audit-verify --tenant $TENANT | grep events`. Wait five seconds after sending before you count.
- `dump` means: `audit-verify --tenant $TENANT --dump`, which prints every sealed event as a line of JSON.
- Each run of `audit-sample emit` also sends one final heartbeat event, so a run of N events adds N + 1 to the count.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `count`, and note the number | Call it N |
| 2 | `audit-sample emit --class sample.action --count 1` | `recorded 1 of 1 fail-closed events; the business action ran 1 times`, in well under a second |
| 3 | `count` | N + 2: the event and the run's final heartbeat |
| 4 | `./ctl.sh ingest stop`, then `audit-sample emit --class sample.action --count 5 --instance survivor` | `ingest: stopped`. Then `recorded 5 of 5`: the collector has them on disk, although ingest is down |
| 5 | `./ctl.sh collector kill`, `./ctl.sh collector start`, `./ctl.sh ingest start` | `collector: killed`, `collector: started`, `ingest: started` |
| 6 | Wait five seconds. `dump \| grep -c '"emitter_instance":"survivor"'` | 6: the five events and the final heartbeat, each once |
| 7 | `count` | N + 8. `verification passed` |
| 8 | `./ctl.sh collector stop`, then `audit-sample emit --class sample.action --count 1; echo "exit $?"` | A message holding `audit event was not recorded` and `not reachable`. Then `the business action did NOT run`, `recorded 0 of 1` and `exit 1` |
| 9 | With the collector still stopped: `audit-sample emit --class sample.view --count 3; echo "exit $?"` | `handed off 0 fail-open events, dropped 3` and `exit 0`: a fail-open emit carries on and counts the loss |
| 10 | `./ctl.sh collector start`, then `audit-sample emit --class sample.action --count 1 --note "the launch codes"` | `recorded 1 of 1` |
| 11 | Wait five seconds. `dump \| grep -c "launch codes"` | 0: the value never reached the evidence log readable |
| 12 | `dump \| grep '"note"' \| tail -n 1` | The `note` field holds `"enc":"x25519-xsalsa20-poly1305"`, a `key_id` and a `ct`. `"redactions":["extension.note"]` is present |
| 13 | In the same line, find `emitter_signature`; compare its `key_id` with `echo $COLLECTOR_KEY_ID` | They are equal: the event is signed by the collector's enrolled key |
| 14 | Give the collector a key that is not enrolled: `./ctl.sh collector stop`; `auditd keygen --out data/collector/other.key`; `sed -i.bak 's/signing.key/other.key/' run/collector.env`; `./ctl.sh collector start` | Keygen prints a `public_key`. `collector: started` |
| 15 | `count`, then `audit-sample emit --class sample.action --count 2 --instance unenrolled`, wait five seconds, `count` again | `recorded 2 of 2`: the collector took them. The count does not change: ingest refused the batch |
| 16 | `grep -c "batch refused" logs/ingest.log` | 1 or more. The line says `not signed with the emitter's enrolled key` |
| 17 | Put the enrolled key back: `./ctl.sh collector stop`; `mv run/collector.env.bak run/collector.env`; `./ctl.sh collector start`. Wait five seconds. `dump \| grep -c '"emitter_instance":"unenrolled"'` | 3: the two events and the heartbeat were kept in the spool and delivered once the key was right |
| 18 | A service with no SDK: `audit-sample lines --count 2 >> $LINES_FILE`. Wait five seconds. `dump \| grep -c '"source_id":"audit-sample-lines"'` | 2 |
| 19 | `dump \| grep '"source_id":"audit-sample-lines"' \| head -n 1` | The line holds `"source_class":"observed"` and an `emitter_signature` |
| 20 | `audit-verify --tenant $TENANT` | `verification passed`, with no `not sealed` line |
| 21 | `./down.sh` | `lab: nothing left` |

**Not shown in the lab**

- *The Python and TypeScript SDKs.* The bundle has no Python or Node.js. The automated test `TestPythonAndTypeScriptSDKs` runs both SDKs through the real collector: fail-closed raises when the collector is down, sequence numbers run from 1 per class, the final heartbeat arrives, and a sensitive value is encrypted.
- *A full spool.* The automated test `TestSpoolFull` fills a spool of three events and checks that the next fail-closed emit is refused with `sending queue is full`.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
