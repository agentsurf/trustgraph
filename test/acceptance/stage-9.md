# Stage 9 acceptance: retention, analytics and export

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `get` below means: `curl -s -H "Authorization: Bearer $TOKEN" "$API<path>"`. `ask <question>` means `get /v1/questions/<question>`. Wait five seconds after a demo run before asking.
- Two more grants are in `lab.env`: `$REID_TOKEN` (investigator) and `$REID2_TOKEN` (supervisor) may decrypt sensitive fields. The lab marks `sample.action`'s `note` as a field that takes two people.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `audit-sample emit --class sample.metric --count 1000`, wait five seconds, `ask "volume?class=sample.metric"` | `counted` near 100, `"sampling_rate":0.1`, `"exact":false`, and `estimated` ten times the count: the collector kept one in ten, by the class's published rule, and the figure says so |
| 2 | `ask "volume?class=sample.action"` and `ask "volume?class=iam.grant"` | Each `"exact":true` with `"sampling_rate":1` and no `estimated`: a control class is never sampled |
| 3 | `auditd findings --tenant $TENANT \| grep -c sample.metric` | `0`: thinning by rule is not reported as loss |
| 4 | `./demo-agent.sh --deny --repeat 12`, wait five seconds, `ask denials` | A `consequence` of kind `alert`. One agent with `"denied":12` and `"alert":true`; `"alerts":1` |
| 5 | `./demo-agent.sh`, `source run.env`, `A=$agent_id`. Wait fifteen seconds. `./demo-agent.sh --agent-id $A --tool crm.export`, wait five seconds, `ask "drift?window=10s"` | One entry: agent `$A`, tool `crm.export`. No other agent is listed |
| 6 | `./demo-agent.sh --vendor echo`, wait five seconds, `ask attributable-coverage` | `effects`, `attributable` and a `share`, and beside them `"declared_gaps":1` naming `legacy-erp`. The effect smoke committed through the outbox traces to no human and is listed under `unattributed` |
| 7 | `ask standing-access` | Counts of standing and just-in-time grants, with `"sampling_rate":1` |
| 8 | `get "/v1/export?format=ocsf" > day.ocsf.jsonl`, then `audit-verify --ocsf day.ocsf.jsonl` | A count per OCSF class, then `OCSF validation passed` |
| 9 | `E=$(get "/v1/events?class=sample.action&source=audit-sample&limit=1" \| grep -o '"id":"[0-9a-f-]*"' \| head -n 1 \| cut -d'"' -f4)`: the first `sample.action` smoke sent, which carries a secret note. `get "/v1/events/$E" \| grep -c "smoke secret"` and `get "/v1/events/$E" \| grep -o '"note":{[^}]*' \| cut -c1-60` | `0`: reading the event does not show the note. In its place is an encrypted envelope |
| 10 | `curl -s -X POST -H "Authorization: Bearer $TOKEN" --data '{"event":"'$E'","field":"note","reason":"test"}' "$API/v1/reidentify"` | `"reason":"not_reidentify_grant"` |
| 11 | The same with `$REID_TOKEN` | `"status":"pending"` and a `request` id: the field takes two people. Keep the id: `R=rid_...` |
| 12 | `curl -s -X POST -H "Authorization: Bearer $REID_TOKEN" "$API/v1/reidentify/$R/approve"`, then the same with `$REID2_TOKEN` | First `"reason":"same_person"`. Then `"status":"approved"`, `"approved_by":"supervisor@lab.example"` |
| 13 | Step 11 again. Wait five seconds. `get "/v1/events?class=audit.reidentify"` | `"value":"smoke secret"` with `decrypted_by` and `approved_by`. One `audit.reidentify` event whose principal is the investigator and whose `approver` is the supervisor |
| 14 | Open `$API/ui/chain?event=<tool_call_event from run.env>&token=$TOKEN` and `$API/ui/coverage?token=$TOKEN` in a browser | On both, observed (green, solid), attested (blue, dashed), derived (purple, dotted) and absent (red, hatched) each have their own label and look. The chain page shows its links as derived; the coverage page shows `legacy-erp` as absent with its reason |
| 15 | `auditd retention set --tenant $TENANT --class execution --keep 10s`, `auditd retention set --tenant $TENANT --class control --keep 10s`, `auditd retention show --tenant $TENANT` | The first sets `rule_version=1`. The second is refused: `control-class events are kept whole`. `show` lists both |
| 16 | `auditd hold place --tenant $TENANT --from 2020-01-01T00:00:00Z --to 2099-01-01T00:00:00Z --reason "test hold"`; keep `hold_id`. Wait ten seconds. `auditd retention run --tenant $TENANT` | Lines beginning `held`, then `removed 0 segments ...; N kept under hold`. Nothing under hold is deleted |
| 17 | Wait five seconds. `get "/v1/events?class=audit.tombstone" \| grep -o '"outcome":"[a-z]*"'` | `"outcome":"denied"`: the refusal is recorded, with the hold as its `authority` |
| 18 | `auditd hold release --tenant $TENANT --id <hold_id>`, then `auditd retention run --tenant $TENANT` | Lines beginning `removed`, each for an `execution` segment and none for `control`, then a total |
| 19 | `F=$(find $TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/tomb -name '*.json' \| head -n 1); cat $F` | A signed tombstone: the segment, its `tree_root`, the `rule` and `rule_version`, `deleted_at`, `deleted_by`, and a `signature` |
| 20 | `audit-verify --tenant $TENANT` | A `tombstones` line counting the removed segments and their events, then `verification passed`: the tombstones are accounted for, not reported as holes |
| 21 | `ask "volume?class=sample.metric"` and `ask "volume?class=sample.action"` | `sample.metric` is gone from the figures: its segments were removed. `sample.action` is unchanged |
| 22 | `auditd project --tenant $TENANT` | The Parquet file's path and event count, then `the columnar store and the index agree on all 6 fixed queries`. If it reports a difference, run it again: the log is being written as you run it |
| 23 | `./down.sh` | `lab: nothing left` |

**What this stage does not show**

- ClickHouse. The projection is Parquet files checked against the index; the table definition in `deploy/clickhouse/` has not been loaded anywhere.
- Full OCSF schema validation. The bundled validator checks the attributes OCSF 1.3 requires of the three mapped classes.
- Retention on an S3 bucket with object lock, where the bucket's own retention period must also have passed.
- The connectors' own records that they read a source to its end are execution class. Once retention removes them, coverage for a time that far back no longer shows when a source was last heard from. With the lab's ten-second rule that happens almost at once; a production rule keeps them for as long as the answers they support are asked for.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
