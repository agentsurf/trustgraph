# Stage 7 acceptance: coverage and time

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `get` below means: `curl -s -H "Authorization: Bearer $TOKEN" "$API<path>"`. To read an answer more easily, pipe it through `tr ',' '\n'`.
- Lab timings are compressed: a source is silent after 20 seconds unheard (an hour in production), and an event may be on its way for 5 seconds after it happens (five minutes in production).
- Do the steps in order. Step 17 teaches the service that the identity provider can deliver an hour late, after which new answers stay provisional for an hour.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `auditd coverage show --tenant $TENANT` | `coverage manifest version 6`. One line per source: `idp` and `agent-registry` arrive by `connector`; `audit-sample`, `agent-runtime` and `tool-gateway` by `sdk`; `legacy-erp` shows `no data: no_audit_interface`. Each source has a state, when it was last heard, its horizon and its measured delay. Below the table, what each cannot see. Three more lines, marked `the service's own`, are where the service keeps its own records |
| 2 | `get /v1/coverage` | The same as JSON, as of now: `"manifest_version":6`, a `sources` entry each with `arrives`, `emits`, `cannot_see`, `state`, `heard_through`, `horizon_seconds` and `measured_delay`; `legacy-erp` with `"state":"gap"` and its `gap_reason`; the four `gap_reasons` listed |
| 3 | `./identity.sh grants-basic`, then `./demo-agent.sh --agent-id crm-helper --owner pat@lab.example --credential cred-crm-helper --integration legacy-erp`, then `source run.env`. Wait five seconds. `get "/v1/chains?event=$tool_call_event" > chain.json`, then `grep -o '"declared":[a-z]*,"gap":true[^}]*' chain.json` | A gap node: `"id":"gap:legacy-erp"`, `"reason":"no_audit_interface"`, `"declared":true`, `"source_class":"absent"`, `"manifest_version":6`. The gap is in the chain, not missing from it |
| 4 | `grep -o '"method":"coverage-manifest"[^}]*' chain.json` | One edge from the tool call to `gap:legacy-erp` |
| 5 | `./demo-agent.sh --integration warehouse`, `source run.env`, wait five seconds, `get "/v1/chains?event=$tool_call_event" \| grep -o '"declared":[a-z]*,"gap":true[^}]*'` | A gap for `warehouse` with `"reason":"not_enabled"` and `"declared":false`: the manifest does not list that system at all |
| 6 | `./demo-agent.sh`, `source run.env`, wait five seconds, `get "/v1/chains?event=$tool_call_event" \| grep -c '"gap":true'` | `0`: the tool gateway reports on `salesforce`, so there is no gap |
| 7 | Straight after a run, and again ten seconds later: `get "/v1/chains?event=$tool_call_event" \| grep -o '"provisional":[a-z]*'` | First `true`, with the sources it is waiting on under `behind`; later `false` |
| 8 | `./ctl.sh mock stop`. Wait thirty seconds. `auditd findings --tenant $TENANT \| grep silent_source` | Two findings: `source idp has gone quiet: it has not been heard from since ... (not_heard_from)`, and the same for `agent-registry`. None for the demo services, which the manifest marks as intermittent |
| 9 | `auditd coverage show --tenant $TENANT \| grep -E "idp\|agent-registry"` | Both `silent`, with the time each was last heard from |
| 10 | `TO=$(date -u +%Y-%m-%dT%H:%M:%SZ)`. Wait six seconds. `get "/v1/questions/attestation?from=2020-01-01T00:00:00Z&to=$TO" > pack1.json`, then `audit-verify --pack pack1.json` | `PROVISIONAL  not yet final: still waiting on agent-registry, idp`. Also the pack id, the as-of time, `manifest     version 6`, a line per source with the two connectors `silent` and the demo services `idle`, `legacy-erp ... no data: no_audit_interface`, the checkpoint `as anchored`, `signature    valid`, and `pack verification passed` |
| 11 | `grep -o '"kind":"silent_source"[^}]*' pack1.json` and `grep -o '"gaps":\[[^]]*\]' pack1.json` | The two open silence findings and the declared hole are in the pack itself |
| 12 | `./ctl.sh mock start`. Wait fifteen seconds. `get "/v1/questions/attestation?from=2020-01-01T00:00:00Z&to=$TO" > pack2.json`, then `audit-verify --pack pack2.json` | `final        every source was complete through the end of the period`. A different pack id |
| 13 | `ID=$(grep -o 'pack_[0-9a-f]\{32\}' pack1.json \| head -n 1); get "/v1/packs/$ID" > again.json; cmp pack1.json again.json && echo unchanged` | `unchanged`: the first pack is still retrievable, byte for byte |
| 14 | `auditd findings --tenant $TENANT --all \| grep silent_source` | Both findings are resolved: `the source is reporting again`. They are not deleted |
| 15 | Change one character of `pack1.json`: `sed 's/"provisional":true/"provisional":false/' pack1.json > forged.json; audit-verify --pack forged.json; echo "exit $?"` | `FAIL  the pack's content does not match its id: it was changed after it was made`, `pack verification FAILED`, `exit 1` |
| 16 | `auditd coverage declare --tenant $TENANT --source warehouse --arrives none --gap-reason out_of_scope --note "not in this contract"`, then `get /v1/coverage \| grep -o '"manifest_version":[0-9]*'`, `grep -o '"manifest_version":[0-9]*' pack1.json \| head -n 1` and `auditd coverage versions --tenant $TENANT` | `manifest_version=7`. Coverage now cites version 7; the pack made earlier still cites 6. Seven versions listed, each with who made it and why |
| 17 | `source run.env` is still the run from step 6; use the run from step 3 instead: keep its id now if you have not: it is the `run_event` printed in step 3. `BEFORE=$(date -u +%Y-%m-%dT%H:%M:%SZ)`, wait two seconds, `./identity.sh late-event`. Wait five seconds. `get "/v1/chains?event=<run_event from step 3>" \| grep -c '"class":"iam.revoke"'`, and the same with `&as_of=$BEFORE` | `1` now: the provider delivered, an hour late, that the grant the agent used was revoked. `0` as of `$BEFORE`. Repeat each: the answers do not change |
| 18 | `auditd coverage show --tenant $TENANT \| grep idp` | The `idp` horizon is now about an hour, with a p95 delay to match: the service measured the late delivery. Answers that depend on the provider are provisional for that long |
| 19 | `audit-verify --tenant $TENANT` | `verification passed` |
| 20 | `./down.sh` | `lab: nothing left` |

**What this stage does not yet show**

- A gap is drawn where a tool call goes to a system with no source. Effects observed in a system of record, and gaps on the way back from them, arrive at stage 8.
- Expected volume is declared in the manifest, or taken from a source's own average once it has a day of history. The lab's sources have neither, so step 8 shows the "not heard from" kind of quiet. The other kind, heard from but far below its normal volume, is covered by the automated tests.
- The pack is JSON. A rendered page for it arrives at stage 9.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
