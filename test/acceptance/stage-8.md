# Stage 8 acceptance: effects and inferred edges

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `get` below means: `curl -s -H "Authorization: Bearer $TOKEN" "$API<path>"`. `chain` means `get "/v1/chains?event=$tool_call_event"`. Wait five seconds after a demo run or a script before asking.
- `edge` below means the edge into the effect: `... | grep -o '"asserted_at":[^{}]*{[^{}]*}[^{}]*"method":"[a-z-]*"' | grep -E 'native-reference|actor-time'`.
- The demo service's database is a file: `$DEMO_DB`. The mock system of record's audit log is `$MOCK_DIR/vendor.jsonl`.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `./demo-outbox.sh --commit`, then `source outbox.env` | `transaction=committed`, `account_rows=1`, `outbox_rows=1`: the row is in the demo database, and so is its record |
| 2 | Wait five seconds. `get "/v1/events?class=record.effect&source=demo-ledger" \| tr '{' '\n' \| grep $change_id` | One `record.effect` event with that `change_id`, the `id` printed as `event_id`, `"emitter_instance":"outbox/demo-ledger"`, and `"source_class":"observed"` |
| 3 | `./demo-outbox.sh --rollback`, then `source outbox.env`. Wait five seconds. `get "/v1/events?class=record.effect&source=demo-ledger" \| grep -c $change_id` | `transaction=rolled-back`, `account_rows=0`, `outbox_rows=0`, then `0`: no row and no event |
| 4 | `./demo-outbox.sh --commit` again, wait five seconds, `auditd completeness --tenant $TENANT \| grep -A3 outbox/demo-ledger` | The outbox's `record.effect` line shows nothing missing: the rolled-back transaction left no hole in the sequence |
| 5 | `./demo-agent.sh --vendor echo`, `source run.env`, wait five seconds, `chain > echo.json`, then `grep -o '"class":"record.effect"' echo.json` and the `edge` of `echo.json` | The chain reaches a `record.effect` from `crm-vendor`, marked `attested`. Its edge says `"method":"native-reference"` with `"confidence":1` and the `request_id` the vendor kept: exact |
| 6 | `grep -o '"weakest_link":{[^}]*}' echo.json` | `"confidence":1` |
| 7 | `./demo-agent.sh --vendor silent`, `source run.env`, wait five seconds, `chain > silent.json`, the `edge` of `silent.json`, and `grep -o '"weakest_link":{[^}]*}' silent.json` | The edge says `"method":"actor-time"`, `"confidence":0.8`, `"candidates":1`. The weakest link is that same edge, with the same confidence |
| 8 | `./demo-agent.sh --vendor silent --competing 5`, `source run.env`, wait five seconds, the `edge` of `chain` | `"method":"actor-time"`, `"candidates":6`, and a confidence of about `0.13`: visibly lower than step 7 |
| 9 | `./demo-agent.sh --vendor silent --competing 1`, `source run.env`. Wait five seconds. `chain > before.json`, the `edge` of `before.json` | `"method":"actor-time"`, `"confidence":0.4`, `"candidates":2`. The run printed `other_call_id`: the request of the other run that could have made the change |
| 10 | `NOTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)`. Wait two seconds. `./vendor.sh late-contradiction`. Wait five seconds. `auditd findings --tenant $TENANT \| grep correction` | A `correction`: the effect `was linked to ... by actor-time (confidence 0.40) and is now linked to ... by native-reference`, with the reason `the system's own record names request <other_call_id>`, and a count of earlier reads answered with the old link that is at least 1 |
| 11 | `chain \| grep -c $change_id` | `0`: the effect is no longer in the chain of the call that did not cause it |
| 12 | `get "/v1/chains?event=$tool_call_event&as_of=$NOTED" > asof.json`, the `edge` of `asof.json`, and `grep -c $change_id asof.json` | The old inferred edge, exactly as in step 9: `actor-time`, `0.4`. The effect is in the chain as it was known then |
| 13 | `auditd calibration --tenant $TENANT` | A line per inferred method. `actor-time`: three links made, one settled by an exact join, none right, accuracy `0.00`, mean stated confidence `0.40`. `fingerprint`: none |
| 14 | `get /v1/questions/calibration` | The same as JSON, with a `consequence` of kind `report` |
| 15 | `sqlite3 $TRUSTGRAPH_DATA_DIR/trustgraph.db "update edges set confidence = 1"` and `... "delete from aliases"`, if `sqlite3` is installed | Each is refused: `edges is append-only: a correction is a new row that supersedes the old one`, and the same for `aliases` |
| 16 | `AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)`. Wait five seconds. `get "/v1/chains?event=$tool_call_event&as_of=$AT" > b.json`, `auditd rebuild --tenant $TENANT`, the same into `a.json`, `cmp a.json b.json && echo identical`, then `auditd findings --tenant $TENANT --all \| grep -c correction` | `identical`, and still one correction: the supersession was rebuilt from the evidence, and no second correction was raised |
| 17 | `audit-verify --tenant $TENANT` | `verification passed` |
| 18 | `./down.sh` | `lab: nothing left` |

**What this stage does not yet show**

- The fingerprint join is covered by the automated tests. The lab's mock system of record keeps either the request id or nothing.
- The starting confidences, 0.95 and 0.8, are a first setting. The calibration report is what they are retuned from, once there are enough settled cases.
- The correction names the reads that were answered with the old link. Notifying whoever made them is outside this service.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
