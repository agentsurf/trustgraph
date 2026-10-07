# Stage 1 acceptance: ingest, evidence log, sealer, verifier

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D: `./down.sh`, `./preflight.sh`, `./up.sh`, `./seed.sh`, `source lab.env`, `./smoke.sh`. Smoke must pass.
- All commands below run in the shell where you ran `source lab.env`. That puts the tools on your `PATH` and sets `$TENANT` and `$TRUSTGRAPH_DATA_DIR`.
- Smoke has already sent events, so counts below are "at least", or are differences between two runs of the same command.
- Record each step in `results-template.md`.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `audit-verify --tenant $TENANT` and note the `events` number | `verification passed`. Call the number N |
| 2 | `audit-sample send --direct --count 10` | `sent 10, accepted 10, rejected 0` |
| 3 | `find $TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/seg -name '*.jsonl.zst'` | Files under `seg/control/` and under `seg/execution/`, in year/month/day/hour folders |
| 4 | Optional, needs `zstd`: `zstd -dc <one of those files> \| head -n 1` | One line of JSON holding `"class"`, `"receipt_time"`, `"source_class":"observed"` and `"retention_class"` |
| 5 | Wait five seconds. `ls $TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/ckpt/ $TRUSTGRAPH_DATA_DIR/anchor/t/$TENANT/ckpt/` | The same numbered `.json` checkpoint files in both folders |
| 6 | `cmp` the newest checkpoint in the two folders | No output: the copies are identical |
| 7 | `audit-verify --tenant $TENANT` | `verification passed`. `events` is N + 10. No `not sealed` line |
| 8 | `mkdir copy && cp $(find $TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/seg -name '*.jsonl.zst') copy/` then `audit-verify --tenant $TENANT --segments-dir copy` | `verification passed` |
| 9 | Change one byte of one copied file: `f=$(ls copy/* \| head -n 1); chmod u+w $f; printf 'X' \| dd of=$f bs=1 seek=20 conv=notrunc` then verify the copy again | Exit 1. A `FAIL` line names that file's segment. Last line: `verification FAILED` |
| 10 | Try to overwrite a stored segment: `echo x > $(find $TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/seg -name '*.jsonl.zst' \| head -n 1)` | `Permission denied`. `audit-verify --tenant $TENANT` still passes |
| 11 | `audit-sample send --direct --count 1 --raw-class made.up.thing` | `accepted 0, rejected 1` and `unregistered_class: class: "made.up.thing" is not a registered class` |
| 12 | Wait five seconds. `audit-verify --tenant $TENANT` | `verification passed`. `events` is N + 11: the extra one is the refusal record |
| 13 | `TRUSTGRAPH_TOKEN=tge_wrong audit-sample send --direct --count 1` | Exit 1. The message holds `401` |
| 14 | `audit-verify --tenant $OTHER_TENANT` | Exit 1. `no checkpoints for tenant`: the other tenant's log is empty and separate |
| 15 | In `deploy/lab/`: stop and start the service without removing data: `kill $(cat run/auditd.pid)`, wait two seconds, `./up.sh`. Then `audit-sample send --direct --count 2`, wait five seconds, `audit-verify --tenant $TENANT` | `up.sh` says `lab: up`. `verification passed`. `events` is N + 13 |
| 16 | Last, because it damages the lab: `f=$(find $TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/seg -name '*.jsonl.zst' \| head -n 1); rm -f $f; audit-verify --tenant $TENANT` | Exit 1. A `FAIL` line says that segment `is missing` and names the checkpoint that sealed it |
| 17 | `./down.sh` | `lab: nothing left` |

**Not shown in the lab**

- *Stopping the database does not stop ingest.* SQLite lives inside the service, so there is nothing to stop. The automated test `TestPostgresAndDatabaseOutage` removes a PostgreSQL database under a running ingest, checks that events are still acknowledged, and restarts ingest without it. To see it by hand, use the production shape in section 4.5.
- *Object lock.* The lab makes files read-only. In production the bucket refuses the overwrite and the delete; `auditd` will not start on a bucket without object lock.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
