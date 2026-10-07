# Stage 4 acceptance: hot index and audited reads

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `source lab.env` sets `$API` and five read grants: `$TOKEN` (an auditor, everything, 24 hours), `$TEAM_TOKEN` (one service's team, source `audit-sample` only), `$SHORT_TOKEN` (45 seconds from seeding), `$STAFF_TOKEN` (the vendor's staff) and `$OTHER_TOKEN` (an auditor of the other tenant).
- `q` below means: `curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?..."` with the query shown. Use another token where the step says so.
- An event is readable a few seconds after it is sent: it is sealed, then indexed. Wait five seconds after sending before you read.
- The answers are single lines of JSON. Pipe through `tr ',' '\n'` to read them more easily.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `audit-sample emit --class sample.action --count 3`. Wait five seconds. `q` with `class=sample.action&principal=alice@example.test` | `"count"` is 3 or more. Each event holds `"source_class":"observed"`, `"segment":"t/..."`, `"ingest_seq"` and `"leaf_hash"`. The answer ends with `"watermark":{"checkpoint_seq":N}` |
| 2 | Wait five seconds. `q` with `class=audit.query` | Your query from step 1 is there: `"query":"/v1/events?class=sample.action&principal=alice@example.test"`, `"id":"auditor@lab.example"`, `"outcome":"allowed"`, and an `"authority"` holding the grant id |
| 3 | The short grant lasts 45 seconds from seeding. If less than a minute has passed since `./seed.sh`, wait until it has. Then `curl -s -H "Authorization: Bearer $SHORT_TOKEN" "$API/v1/events"` | `"reason":"expired"` and a message saying when it ended. No events |
| 4 | `curl -s -H "Authorization: Bearer $TEAM_TOKEN" "$API/v1/events?source=audit-api"` | `"reason":"out_of_scope"`. No events |
| 5 | `curl -s -H "Authorization: Bearer $TEAM_TOKEN" "$API/v1/events?limit=1000" \| grep -c '"source_id":"audit-api"'` | 0: an open question under a service grant returns that service's events only |
| 6 | Wait five seconds. `q` with `class=audit.query&principal=audit-sample-team` | Two events: the refused read from step 4 with `"outcome":"denied"`, and the one from step 5 with `"outcome":"allowed"` |
| 7 | `curl -s -H "Authorization: Bearer $OTHER_TOKEN" "$API/v1/events?principal=alice@example.test"` | `"count":0` and an empty list: no error, and no hint that this tenant's data exists |
| 8 | `curl -s "$API/v1/events"` and `curl -s -H "Authorization: Bearer tgr_made_up" "$API/v1/events"` | Both: `"reason":"no_grant"` |
| 9 | Make the evidence log unwritable: `find data/evidence -type d -exec chmod a-w {} +`. Then `q` with `class=sample.action`. Then put it back: `find data/evidence -type d -exec chmod u+w {} +` | `"reason":"not_recorded"` and `this read could not be recorded, so it was not served`. No events |
| 10 | `q` with `class=sample.action&limit=1` | Served again |
| 11 | Pick a time bound: `TO=$(date -u +%Y-%m-%dT%H:%M:%SZ)`. Save three answers: `for p in "to=$TO" "principal=alice@example.test&to=$TO" "class=sample.view&to=$TO"; do curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?$p" \| sed 's/,"watermark".*//' ; done > before.txt` | `before.txt` has three lines, each holding events |
| 12 | `auditd rebuild --tenant $TENANT`, then repeat the loop from step 11 into `after.txt`, then `cmp before.txt after.txt && echo identical` | `index rebuilt for tenant ...`, then `identical`: the index was emptied and refilled and the events are the same, byte for byte |
| 13 | `curl -s -H "Authorization: Bearer $STAFF_TOKEN" "$API/v1/events?limit=1"`. Wait five seconds. `q` with `class=audit.staff_access` | The staff read is served. Then one event with `"id":"sre@vendor.example"` and `"reason":"lab support case 1"`: the tenant sees it without asking anyone |
| 14 | `curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/export?class=sample.action" > export.jsonl`, then `audit-verify --export export.jsonl` | `events N, each proved to be in a signed checkpoint` and `export verification passed` |
| 15 | `echo $TENANT_PUBLIC_KEY > tenant.pub; audit-verify --export export.jsonl --public-key tenant.pub` | The same result, from the file and the public key alone |
| 16 | `sed -i.bak 's/transfer/transfeR/' export.jsonl; audit-verify --export export.jsonl` | Exit 1. A `FAIL` line says an event `was altered, or was never sealed there`. Last line: `export verification FAILED` |
| 17 | One event with its proof: take an `"id"` from step 1 and run `curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/<id>?proof=1"` | The event, its exact `"line"`, a `"proof"` with `segment`, `line`, `tree_size`, `path` and `checkpoint_seq`, and the signed `"checkpoint"` |
| 18 | `auditd grant list --tenant lab` | Four grants for this tenant, each with its grantee, expiry and scope. The short one is marked `the read grant has expired`. Last line: `4 grants` |
| 19 | `audit-verify --tenant $TENANT` | `verification passed` |
| 20 | `./down.sh` | `lab: nothing left` |

**Not shown in the lab**

- *Separate processes on PostgreSQL.* `TestSeparateRolesOnPostgres` runs ingest, sealer, worker and API as four processes on PostgreSQL. There the database itself also refuses another tenant's rows.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
