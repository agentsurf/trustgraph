# Stage 5 acceptance: the agent pack and the first chain

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- `./demo-agent.sh` plays an agent runtime and a tool gateway. It saves the ids it prints in `run.env`; run `source run.env` after it to use them.
- `chain` below means: `curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/chains?event=<id>"`. Wait five seconds after a demo run before asking: the events are sealed, indexed and linked first.
- To read an answer more easily, pipe it through `tr ',' '\n'`.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)`, then `./demo-agent.sh --task update-crm`, then `source run.env` | Lines for `agent_id`, `run_id`, `chain_id`, `approval_event`, `run_event`, `decision_event`, `tool_call_event`, `tool_result_event`. `gateway_saw_chain_id` equals `chain_id`: the id survived the hop into the tool call |
| 2 | Wait five seconds. `chain` with `$tool_call_event`, then count the nodes: `... \| grep -o '"class":"[a-z.]*"' \| sort \| uniq -c` | One each of `agent.identity.registered`, `approval.granted`, `agent.run.start`, `policy.decision`, `agent.tool.call`, `agent.tool.result`, `agent.run.end` |
| 3 | The same answer: `... \| grep -o '"method":"[a-z-]*","to"' \| sort \| uniq -c` and `... \| grep -o '"asserted_by":"[^"]*"' \| sort \| uniq -c` | Six edges, all `propagated-id`, all asserted by `agent/propagated-id@1` |
| 4 | The same answer: `... \| grep -o '"source_class":"[a-z]*"' \| sort \| uniq -c` | Seven `observed`: every node shows its source class |
| 5 | The same answer: `... \| grep -o '"weakest_link":{[^}]*}'` and `... \| grep -o '"watermarks":\[[^]]*\]'` | The weakest link has `"confidence":1`. Two watermarks, for `agent-runtime` and `tool-gateway`, each with `received_through` |
| 6 | The chain as of before the run: `chain` with `$tool_call_event&as_of=$NOW` | `"nodes":[]` and `"edges":[]`. Not an error |
| 7 | `curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/questions/incident?event=$tool_result_event"` | `"question":"incident"`, a `consequence` of kind `investigation`, `authorising_humans` naming `alice@example.test`, a `path_to_authority` from `agent.tool.result` through `agent.tool.call` and `agent.run.start` to `approval.granted`, and `"same_signature":[]` |
| 8 | Keep the first run's ids: `first_call=$tool_call_event; first_result=$tool_result_event; first_agent=$agent_id`. Run the same agent again: `./demo-agent.sh --agent-id $first_agent`. Wait five seconds. Ask the incident question for `$first_result` again | `same_signature` now lists one other tool call, with the new `run_id` |
| 9 | `chain` with `$first_call`, then `... \| grep -c '"class":"agent.run.start"'` | 1: the second run of the same agent is not in the first run's chain |
| 10 | `./demo-agent.sh --deny`, `source run.env` | No `tool_result_event` line |
| 11 | Wait five seconds. `chain` with `$tool_call_event` | A `policy.decision` with `"decision":"denied"`, an `agent.tool.call` with `"outcome":"denied"`, and no `agent.tool.result`: the chain ends at the denial |
| 12 | `./demo-agent.sh --tools 2`, `source run.env`. Wait five seconds. `chain` with `$tool_call_event`, then `... \| grep -o '"class":"agent.tool.[a-z]*"' \| sort \| uniq -c` | Two `agent.tool.call` and two `agent.tool.result`: two branches from one run |
| 13 | Wait five seconds. Fix a time and save the first chain: `AT=$(date -u +%Y-%m-%dT%H:%M:%SZ); curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/chains?event=$first_call&as_of=$AT" > before.json` | `before.json` holds the seven nodes and six edges |
| 14 | `auditd rebuild --tenant $TENANT`, then the same `curl` into `after.json`, then `cmp before.json after.json && echo identical` | `index rebuilt for tenant ...`, then `identical`: the index and the edges were emptied and rebuilt from the evidence log, and the chain is the same byte for byte |
| 15 | A grant for one service cannot follow a chain: `curl -s -H "Authorization: Bearer $TEAM_TOKEN" "$API/v1/chains?event=$first_call"` | `"reason":"out_of_scope"` |
| 16 | `curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=audit.query&limit=1000" \| grep -o '"question":"incident"' \| head -n 1` | `"question":"incident"`: the question was recorded like any other read |
| 17 | `audit-verify --tenant $TENANT` | `verification passed` |
| 18 | `./down.sh` | `lab: nothing left` |

**What this stage does not yet show**

- The chain starts at the approval and the agent identity. The grant in an identity provider, and the effect in a system of record, join it at stages 6 and 8.
- Every edge here is exact, because every id was propagated. Inferred edges, with a confidence below 1, arrive at stage 8.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
