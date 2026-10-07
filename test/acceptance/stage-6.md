# Stage 6 acceptance: identity and pull connectors

**Before you start**

- Follow `docs/audit-service-staged-delivery-v1.md` section 4.4, steps A to D. Smoke must pass.
- Run every command from `deploy/lab/`, in the shell where you ran `source lab.env`.
- The lab now runs a third program, the mock sources: an identity provider and an agent registry. Each keeps an audit log, which is a file you can read: `$MOCK_DIR/idp.jsonl` and `$MOCK_DIR/registry.jsonl`. `./identity.sh <script>` appends records to them. The service pulls them every second.
- `get` below means: `curl -s -H "Authorization: Bearer $TOKEN" "$API<path>"`. Wait five seconds after a script or a demo run before asking: the records are pulled, sealed, indexed, resolved and linked first.
- To read an answer more easily, pipe it through `tr ',' '\n'`.
- Smoke has already run the demo agent. Those agents name the owner `alice@example.test`, whom the mock provider has never heard of. Steps 5, 6 and 8 say what that does.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `auditd connector list --tenant $TENANT` and `auditd connector kinds` | Two connectors, `idp` and `agent-registry`, each with a position. For each kind, what it emits and what it cannot see |
| 2 | `./identity.sh grants-basic`, then `cat $MOCK_DIR/idp.jsonl` | Four records printed: a person, an agent they own, and two grants to the agent. The file shows the provider's own log, with dates in the past |
| 3 | Wait five seconds. `get "/v1/events?class=iam.grant&source=idp" \| tr '{' '\n' \| grep g-crm` | Two events, for `g-crm-write` and `g-crm-delete`. Each has `"source_class":"attested"`, `"source_id":"idp"` and `"emitter_instance":"connector/idp"`. The principal is `it-admin@lab.example`, who the provider says made the grant |
| 4 | `./demo-agent.sh --agent-id crm-helper --owner pat@lab.example --credential cred-crm-helper`, then `source run.env`. Wait five seconds. `get "/v1/chains?event=$run_event" > chain.json`, then `grep -o '"class":"[a-z.]*"' chain.json \| sort \| uniq -c` | The chain holds one `iam.grant` and one `agent.identity.registered` besides the run's own events: it begins at the grant |
| 5 | `grep -o '"method":"credential"[^}]*' chain.json`, `grep -o '"weakest_link":{[^}]*}' chain.json` and `grep -c g-crm-delete chain.json` | One edge with method `credential`, type `authorised-by`, from the run to the grant. The weakest link has `"confidence":0.9` and method `credential`: a join on a credential is less sure than a propagated id. `0`: the grant the run did not use is not in its chain |
| 6 | `grep -o '"position":1[^}]*' chain.json \| head -n 1`, `grep -o '"owner":{[^}]*}' chain.json \| head -n 1`, then `get "/v1/resolution?system=idp&identifier=u-pat" \| grep -o '"resolved":{[^}]*'` | The agent, second in the run's actor chain, resolves through `self:agent/registry@1`, though the runtime calls its system `agent-registry`. Its `owner` is named `pat@lab.example`, is active, and has the same `entity` as `u-pat`. Keep that entity: `PAT=ent_...` |
| 7 | `auditd findings --tenant $TENANT` | One `orphan_agent` line for each agent smoke registered, with `(owner_unknown)`: the provider's directory is now known, and it has never heard of `alice@example.test`. No line for `crm-helper` |
| 8 | `BEFORE=$(date -u +%Y-%m-%dT%H:%M:%SZ)`, then `./identity.sh reassign-email`. Wait five seconds. `get "/v1/chains?event=$run_event" \| grep -o '"owner":{[^}]*}' \| head -n 1` | Pat's address was given to a new joiner, dated now. The run from step 4 still names Pat's entity as the owner |
| 9 | `get "/v1/resolution?system=email&identifier=pat@lab.example"` | `resolved` is a different entity from `$PAT`: today the address names the new joiner. Keep it: `SAM=ent_...`. `history` lists three rows: Pat's binding, open; a row that `supersedes` it, the same binding with a `valid_to` of the reassignment; and the new joiner's, from that moment |
| 10 | `get "/v1/resolution?system=email&identifier=pat@lab.example&as_of=$BEFORE" \| grep -o '"resolved":{[^}]*'` | `$PAT`: as it was known before the reassignment arrived, the address named Pat |
| 11 | `./demo-agent.sh --owner ""`, then `source run.env`. Wait five seconds. `auditd findings --tenant $TENANT \| grep $agent_id` | An `orphan_agent` finding for the new agent: `the registry names no owner (no_owner)`. Nobody asked for it |
| 12 | `./identity.sh owner-leaves`. Wait five seconds. `auditd findings --tenant $TENANT \| grep crm-helper` | A finding for `crm-helper`: `its owner pat@lab.example has left (owner_departed)`. The address now belongs to someone else, and the agent did not pass to them |
| 13 | `get "/v1/questions/orphans"`, then the same with `?as_of=$BEFORE` | A `consequence` of kind `alert`. Now: `crm-helper` with `owner_departed`, the step 11 agent with `no_owner`, and the smoke agents with `owner_unknown`. As of `$BEFORE`: no `crm-helper` and no step 11 agent |
| 14 | `get "/v1/questions/access-review?subject=crm-helper"` | A `consequence` of kind `report`. `"held_count":2`, `"never_used_count":1`. `g-crm-write` has `"uses":1` and a `last_used`; `g-crm-delete` has `"never_used":true` |
| 15 | `./identity.sh revoke-unused`. Wait five seconds. Ask again | `"held_count":1`, `"never_used_count":0`, `"revoked_count":1` |
| 16 | An override with a read grant: `curl -s -X POST -H "Authorization: Bearer $TOKEN" --data '{"entity":"'$PAT'","system":"email","identifier":"alice@example.test","reason":"test"}' "$API/v1/resolution/overrides"` | `"reason":"not_operator"` |
| 17 | The same with `$OPERATOR_TOKEN` and the reason `"alice is Pat's old address"`. Wait five seconds. `get "/v1/resolution?identifier=alice@example.test"` | `"recorded":true`, then `resolved` is `$PAT` and `history` has one row whose `source` begins `platform/override@1`. Keep its id: `ALIAS=als_...` |
| 18 | `get "/v1/events?class=resolution.override"` | One event. Its principal is `operator@lab.example`, its `authority` is the operator grant, and its extension carries the reason |
| 19 | `auditd findings --tenant $TENANT --all \| grep -A1 "crm-helper-"` | For each smoke agent, a new finding with `(owner_departed)` that `corrects` the earlier one: its owner now resolves to Pat, who has left. The earlier `owner_unknown` finding shows as resolved, `replaced by finding ...`. It is not deleted |
| 20 | An override cannot reach another identifier's alias. Take the id of the first row in the history of `pat@lab.example` (step 9) as `OTHER`, and post: `"entity":"'$SAM'"`, `"identifier":"alice@example.test"`, the reason `"wrong person"`, `"supersedes":"'$OTHER'"` | `"reason":"different_binding"`, with a sentence naming both bindings |
| 21 | Replace the right alias: the same `curl` with `"supersedes":"'$ALIAS'"`. Wait five seconds. `get "/v1/resolution?identifier=alice@example.test"` | `resolved` is `$SAM`. `history` has two rows: the first is still there, and the second has `"supersedes":"<ALIAS>"` and `"supersede_reason":"wrong person"`. The previous alias was superseded with your reason, not deleted |
| 22 | `auditd findings --tenant $TENANT --all \| grep "crm-helper-"` | The smoke agents' `owner_departed` findings are resolved: `somebody answers for the agent again`. The agent from step 11, with no owner named, is still open |
| 23 | Stop the service without warning while records arrive: `./ctl.sh ingest kill`, then `./identity.sh orphan-agent`, then `./ctl.sh ingest start`. Wait ten seconds. `auditd completeness --tenant $TENANT \| tail -n 2` and `get "/v1/events?class=agent.identity.registered&source=agent-registry" \| grep -o '"count":[0-9]*'` | `every sequence is complete`. `"count":2`: the registry's two registrations, each once. The connector resumed where it stopped |
| 24 | `./ctl.sh mock kill`. Wait five seconds. `grep -c "connector failed" logs/ingest.log`, then `./ctl.sh mock start`, wait five seconds, `grep -c "connector recovered" logs/ingest.log` | The failure is logged once for each connector, not once a second. After the restart, each recovers |
| 25 | `AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)`. Wait five seconds. `get "/v1/chains?event=$run_event&as_of=$AT" > before.json; get "/v1/resolution?identifier=pat@lab.example&as_of=$AT" >> before.json`. Then `auditd rebuild --tenant $TENANT`, the same two into `after.json`, and `cmp before.json after.json && echo identical` | `identical`: aliases, like edges, were emptied and rebuilt from the evidence log |
| 26 | `audit-verify --tenant $TENANT` | `verification passed` |
| 27 | `./down.sh` | `lab: nothing left` |

**What this stage does not yet show**

- The provider's log is taken at its word. Whether a connector has fallen silent, and what a source cannot see, are reported at stage 7.
- The lab's demo agent stamps its events with the time it runs, so the run in step 4 is minutes old, not a year old. The automated test dates a run a year back and reassigns the address this month.
- The identity provider is a mock that serves a paged JSON log. A connector for a named provider follows the decision on which comes first.

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
