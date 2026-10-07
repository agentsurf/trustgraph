# Audit Service: Staged Delivery and Test Guide (v1)

As of 2026-10-07. Stages the work in `audit-service-implementation-v1.md`, which implements `audit-service-design-v1.md`. Section marks such as §02 refer to the governing principles note.

## 1. Summary

Ten stages, one per milestone M0 to M9. Each stage ends with something a person can check by hand, not only a passing test suite.

- **Each stage states four things:** what it delivers, how it is tested automatically, what is true afterwards, and how a human checks it.
- **Each stage ships a lab bundle:** one binary and a few scripts that an outside tester can start on one machine with no source access, no container runtime and no cloud account. Section 4 describes it.
- **Nothing here is built yet.** Binary names (`auditd`, `audit-verify`, `audit-lint`, `audit-gen`) and the endpoints `/v1/chains`, `/v1/coverage` and `/v1/questions/...` come from the plan and the note. Every other flag, script, endpoint and port in this document is a proposal to fix in stage 0.

## 2. How to read a stage

| Heading | Meaning |
| --- | --- |
| Delivers | The change or feature that exists after the stage |
| Automated tests | What runs in CI on every change from that stage on |
| Outcome | What is true of the system, stated so it can be checked |
| Human test | Numbered steps a tester follows in the lab, each with an expected result |

**Conventions used in human tests**

- All human tests run against the lab from section 4, at the bundle version for that stage.
- `$API` is the API address, `$TOKEN` a read grant token, `$TENANT` the seeded test tenant. The seed step prints all three.
- `audit-sample` is a small sample emitter shipped in the bundle. It sends events through the SDK and local collector, exactly as a real service would.
- **Time is compressed in the lab.** Settle window, sequence grace period, silence baseline and completeness horizon are configuration. The lab profile sets them to seconds or minutes so a tester does not wait hours. Production values are separate and are not tested by hand.
- A human test passes only if every "Expect" line holds. Anything else is a defect, including a correct result with a confusing message.

**Stage map**

| Stage | Milestone | Delivers | Principle guarded | Who can use the product after it |
| --- | --- | --- | --- | --- |
| 0 | M0 | Frozen contracts, registry, lint and code generation | §01 | Nobody yet |
| 1 | M1 | Ingest, evidence log, sealer, verifier | §04 | Nobody yet |
| 2 | M2 | Collector distribution, Python and TypeScript SDKs | §02 | Pilot emitters |
| 3 | M3 | Completeness accounting, fault suite | §02 | Pilot emitters |
| 4 | M4 | Hot index, audited reads, export | §09 | **Any service** |
| 5 | M5 | Agent pack, first chain | §03 | Agent teams |
| 6 | M6 | Identity, pull connectors | §05 | Security and GRC |
| 7 | M7 | Coverage, time, attestation pack | §06, §07 | Auditors |
| 8 | M8 | Effects, inferred edges, supersession | §03, §06 | Investigators |
| 9 | M9 | Retention, analytics, SIEM export, pages | §08, §10 | Everyone |

## 3. Stages

### Stage 0. Freeze the contracts (M0)

**Delivers**

- Short specs for the core event contract, the OTLP mapping and the correlation convention.
- The registry file format and the ten platform classes (`audit.query`, `audit.export`, `audit.reidentify`, `audit.staff_access`, `audit.refusal`, `audit.drop`, `audit.tombstone`, `audit.hold`, `emitter.heartbeat`, `resolution.override`).
- Canonical JSON hashing with test vectors shared across languages.
- `audit-lint` (validates events and class files) and `audit-gen` (generates SDK constructors).
- Frozen attribute names, header names and the OCSF mapping field.
- The lab skeleton from section 4: scripts that start and stop cleanly.

**Automated tests**

- Every class file in `registry/` passes `audit-lint`. A class file missing owner, retention class or fail-closed flag fails.
- Hash vectors: the same event produces the same hash in Go, Python and TypeScript.
- Generated constructors compile and type-check in each SDK language.
- An event naming an unregistered class fails `audit-lint`.

**Outcome**

- An event with no registered class cannot be built with a generated SDK and fails `audit-lint` in CI.
- Other teams can read the contract and the correlation convention as fixed documents. From here they change only by a new class version.

**Human test**

1. Run `audit-lint registry/`. *Expect:* pass, with a count of classes checked.
2. Copy a class file, delete its `owner` line, lint again. *Expect:* failure naming the file and the missing field.
3. Run `audit-gen --lang python` and open the output. *Expect:* one constructor per class, and no generic constructor that takes a class name as a string.
4. Write a sample event by hand with `class: made.up.thing` and run `audit-lint event.json`. *Expect:* refusal that says the class is not registered.
5. Run the hash-vector check in each language (`audit-lint --vectors`). *Expect:* identical hashes printed side by side.
6. Read the three specs cold. *Expect:* a reviewer who has not seen the design can say what every core field means and which header carries the chain id.

### Stage 1. Spine: ingest, evidence log, sealer, verifier (M1)

**Delivers**

- `auditd ingest`: OTLP over HTTP, emitter authentication, class validation against a cached registry, segment write with a create-only condition, acknowledgement only after the write.
- Refusals: a partial-success response to the sender and an `audit.refusal` record in the log.
- `auditd sealer`: ordering, dedupe by event id, hash tree, chained root, signed checkpoint, copy to the anchor location.
- `audit-verify`: recomputes roots from segments and checks signatures.
- Object lock on the bucket; MinIO for local use.

**Automated tests**

- Round trip: post a batch, read the segment, verify against the checkpoint.
- Tamper: alter one byte of a segment copy; `audit-verify` fails and names the segment.
- Overwrite: a second write to an existing segment key is rejected by the store.
- Duplicate: the same batch posted twice appears once after sealing, with the duplicate marked in the manifest.
- Independence: with the database stopped, ingest still accepts and acknowledges.
- Unclassified event: refused, and a refusal record exists with emitter, sequence number and reason.

**Outcome**

- An event is acknowledged only once it is stored. Accepting events depends on object storage and nothing else.
- A customer can verify custody without trusting the service: segments plus checkpoints plus the published verifier are enough.
- The states *accepted* and *sealed* are distinct and the delay between them is measurable.

**Human test**

*(Amended 2026-10-07 for the single-binary lab. The exact commands are in `test/acceptance/stage-1.md`.)*

1. Post the sample batch: `audit-sample send --direct --count 10`. *Expect:* `sent 10, accepted 10, rejected 0`.
2. List the files under `$TRUSTGRAPH_DATA_DIR/evidence/t/$TENANT/seg/`. *Expect:* two segment files, one under `control` and one under `execution`. Decompressed with `zstd`, each line is readable JSON.
3. Wait for the settle window, then list `.../ckpt/` in the evidence directory and in the anchor directory. *Expect:* the same signed checkpoint in both.
4. Run `audit-verify --tenant $TENANT`. *Expect:* `verification passed`, with checkpoint, segment and event counts.
5. Copy the segments to a folder, change one byte in one file, run `audit-verify --tenant $TENANT --segments-dir ./copy`. *Expect:* failure naming that segment.
6. Try to overwrite a stored segment. *Expect:* refused, because the file is read-only. In production the bucket's object lock refuses it.
7. Post one event with an unregistered class. *Expect:* the answer marks it rejected with a reason, and after sealing the verifier counts one more event: the `audit.refusal` record.
8. Stop the service, start it, send again. *Expect:* sealing carries on from the same chain and verification passes.
9. Delete one stored segment and verify. *Expect:* failure naming the missing segment. Reset the lab afterwards.

Stopping the database while ingest keeps accepting cannot be shown in the lab, because SQLite lives inside the service. It is covered by the automated test against PostgreSQL, and by hand in the production shape of section 4.5.

### Stage 2. Collector distribution and SDKs (M2)

**Before starting:** run the spike from the plan. Under `kill -9`, confirm that a successful local response means the event is on disk and that a full queue returns an error. If not, add the write-ahead receiver. Record the result in the stage notes.

**Delivers**

- The collector distribution: OTLP receiver, file-log receiver for the stdout convention, file-backed queue, and the validate, redact and export components.
- Emitter enrolment and batch signing.
- Python and TypeScript SDKs: sequence per instance and class, correlation from trace context and baggage, fail-closed wait, fail-open drop count, heartbeat.
- Packaging as a node agent and as a sidecar.

**Automated tests**

- A fail-closed emit returns only after the event survives `kill -9` of the collector.
- A fail-closed emit raises when the collector is stopped.
- A fail-open emit returns without waiting; drops are counted.
- Redaction: a field marked sensitive never leaves the collector in clear text.
- Signature: a batch from an unenrolled emitter is refused at ingest.
- Resend: a lost acknowledgement leads to a resend and no duplicate after sealing.
- A structured stdout line arrives as a classed event.

**Outcome**

- A service team can emit with five lines of code and gets the right behaviour from the class, not from a choice it makes.
- The only component in the customer's critical path is the local collector, and only for fail-closed classes.

**Human test**

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-2.md`. The agent classes arrive at stage 5, so the lab uses `sample.action`, which is fail-closed, and `sample.view`, which is fail-open.)*

1. Run `audit-sample emit --class sample.action`. *Expect:* returns in milliseconds; the event is sealed after the next batch.
2. Stop ingest. Emit five fail-closed events. *Expect:* all five return successfully, because the local write succeeded.
3. `kill -9` the collector. Start it. Start ingest. *Expect:* all five events arrive, none twice after sealing.
4. Stop the collector. Emit one fail-closed event. *Expect:* the SDK raises a clear error and the sample's business action does not run.
5. With the collector still stopped, emit fail-open events. *Expect:* returns normally; the drop count equals the number sent.
6. Emit an event with a value in a sensitive field. Read the sealed events. *Expect:* the field is an encrypted envelope, never the clear value.
7. Give the collector a signing key that is not enrolled and emit. *Expect:* ingest refuses the batch; the collector keeps it spooled, and delivers it once the enrolled key is back.
8. Append a valid structured line to the file the collector reads. *Expect:* it appears as a classed event with source class observed.

### Stage 3. Completeness and the fault suite (M3)

**Delivers**

- Sequence reconstruction in the sealer. Holes older than the grace period become findings.
- `audit.drop` records from the collector, and heartbeat handling.
- The fault suite under load: kill the SDK process, collector, ingest, sealer and database; cut the network; fill the spool; fail object storage.
- A completeness report per emitter and class.

**Automated tests**

- The accounting identity, checked on every fault run: events emitted equal events sealed plus events named in refusal and drop records, for every fail-closed class, with no exceptions.
- Each fault in the suite has its own case and its expected row from the design's failure-mode table.
- A clean stop and a kill produce different emitter states (quiet versus silent).
- The suite runs on every change from here on.

**Outcome**

- "We may have lost events" is replaced by a measurement: which sequence numbers, from which instance, in which window.
- Every hole is explained by a refusal, a drop, or a loss finding. There is no fourth case.
- The one accepted loss is visible and bounded: fail-open events not yet handed to the collector when a process dies.

**Human test**

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-3.md`.)*

1. Run `audit-sample load --count 400`. *Expect:* `auditd completeness` shows the emitter complete, nothing missing.
2. Run a load and kill ingest halfway. Restart it. *Expect:* after catch-up, everything issued is sealed. Nothing missing.
3. Run `audit-sample load --count 100 --withhold 41-45`: the sample takes five sequence numbers and sends nothing. *Expect:* after the grace period, one loss finding naming the instance, the class and sequence 41 to 45.
4. Run a load with `--refuse 21-25`: five events are sent in a form ingest must refuse. *Expect:* five sequence holes, each explained by a refusal record. No loss finding.
5. Stop the collector during a load. *Expect:* the events not handed off are reported by the emitter in drop records once the collector is back; the report shows them as dropped, not missing.
6. Stop one emitter cleanly and kill another. *Expect:* the first shows as quiet, with a final heartbeat; the second raises a silence finding.
7. Run the whole fault suite: `./fault-suite.sh`. *Expect:* one line per fault, all showing the identity holds.

### Stage 4. Hot index and audited reads (M4)

**Delivers**

- `auditd worker`: a cursor over sealed segments into `events_idx`, and a `rebuild` command.
- `auditd api`: point lookups by principal, resource, class and time.
- Read grants: scoped, time-boxed, self-expiring.
- Every query emits `audit.query` as a fail-closed class before results are returned.
- The staff access path, with `audit.staff_access` events in the tenant's own log.
- Export of events with inclusion proofs.

**Automated tests**

- A query with an expired grant is refused. A query outside the grant's scope is refused.
- Every served query has a matching `audit.query` event in the tenant's log.
- If the query event cannot be recorded, the query is not served.
- Dropping `events_idx` and rebuilding returns identical results for a fixed query set.
- Tenant isolation: a token for one tenant never returns another tenant's rows.
- An exported event's proof verifies with `audit-verify`.

**Outcome**

- Any service can adopt the product: contract, completeness accounting, search, export and proofs, with no pack.
- No one has standing access to everything, and reading is itself evidence.
- The index is provably a view: it can be destroyed and rebuilt without changing any answer.

**Human test**

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-4.md`.)*

1. Look up events by principal: `curl -H "Authorization: Bearer $TOKEN" "$API/v1/events?principal=..."`. *Expect:* the events sent earlier, each with source class and segment position.
2. Query the `audit.query` class. *Expect:* your own query from step 1 is there, with who asked, the scope and the grant.
3. Use the short-lived token from the seed output after it expires. *Expect:* refused, with a reason that names expiry.
4. Use the service-team token to ask for another service's events. *Expect:* refused as out of scope. The refusal is itself recorded.
5. Use the second tenant's token to ask for `$TENANT` data. *Expect:* nothing returned and no hint that the data exists.
6. Make the evidence log unwritable, then run a query. *Expect:* the query is refused, because the read cannot be recorded.
7. Save the output of three queries. Run `auditd rebuild --tenant $TENANT`. Run the same queries. *Expect:* the same events, byte for byte.
8. Run a query with the staff token. Then, as the tenant, query `audit.staff_access`. *Expect:* the staff read is visible to the tenant without asking anyone.
9. Export a day of events with proofs and run `audit-verify --export file`. *Expect:* pass.

### Stage 5. Agent pack: first chain (M5)

**Delivers**

- Agent classes: `agent.identity.registered`, `agent.identity.rotated`, `agent.identity.retired`, `agent.run.start`, `agent.run.end`, `agent.tool.call`, `agent.tool.result`, `policy.decision`, `approval.granted`.
- SDK instrumentation of the agent runtime and tool gateway, with the chain id carried into each integration call.
- The `propagated-id` linker, the edge table and the as-of filter.
- The chain query `GET /v1/chains?event=<id>&as_of=<time>`.
- The incident question.
- A demo agent and demo tool gateway in the lab.

**Automated tests**

- Rebuilding edges from the evidence log returns a byte-identical chain. This stays as a permanent test.
- Every edge row carries method, confidence, evidence, `asserted_at` and `asserted_by`.
- A run with two tool calls yields two branches, not one line.
- The chain id survives every hop, including the outbound integration call.
- A chain asked for at a time before the run existed returns nothing for that run.

**Outcome**

- From a tool call, an investigator gets the run, the agent and the approval behind it, with each link's method and confidence shown.
- The chain is a query. No assembled chain is stored as truth.

**Human test**

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-5.md`.)*

1. Run the demo agent: `./demo-agent.sh --task update-crm`. *Expect:* it prints the run id and the id of the tool call, and that the tool gateway saw the same chain id the runtime started.
2. Ask for the chain from that tool call, as of now. *Expect:* nodes for agent identity, approval, run, policy decision, tool call, result and run end; every edge says `propagated-id`, confidence 1; each node shows its source class.
3. Check the weakest link reported. *Expect:* 1, and a watermark per source.
4. Ask for the same chain as of a time before the run. *Expect:* empty, not an error.
5. Run the incident question on the tool result. *Expect:* the chain back to the approving human, plus a list of other tool calls with the same signature.
6. Run the demo with `--deny`. *Expect:* a `policy.decision` with outcome denied, no tool result, and a chain that ends at the denial.
7. Save the chain. Rebuild the index and edges. Ask again. *Expect:* identical.

### Stage 6. Identity and pull connectors (M6)

**Delivers**

- The connector framework and a first connector for an identity provider's audit log, with classes `iam.grant` and `iam.revoke`, source class attested.
- The agent registry feed.
- Entities and time-scoped aliases; resolvers; an operator override endpoint that writes `resolution.override`.
- The `credential` linker: run to grant by token or session id.
- The orphans and access review questions.
- A mock identity provider in the lab that serves a scripted audit log.

**Automated tests**

- Reassigning an email alias to a new person leaves last year's chain naming the original owner.
- Connector events are stamped attested, never observed.
- A connector restart resumes from its cursor with no gap and no duplicate after sealing.
- An agent with no owner produces a finding without anyone asking.
- An override writes an event and supersedes the alias; the old alias row remains.
- The raw identifier is unchanged in the evidence after re-resolution.

**Outcome**

- A chain now starts at the grant in the identity provider and crosses a system boundary.
- Attribution stays correct as people join, move and leave.
- The first findings that alarm a customer exist: orphaned agents and unused permissions.

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-6.md`. Three things differ from the steps below. The lab's demo agent stamps its events with the time it runs, so step 3 uses the run made in step 2, a few minutes earlier, in place of last month's; the automated test covers a run dated a year back. Agents registered by earlier demo runs name an owner the mock provider has never heard of, so once the provider's directory is known they are reported as orphans too, with reason `owner_unknown`; step 8 binds that owner to a person and those findings close on their own. And an override takes effect when its event has been sealed and indexed, a few seconds after the request.)*

**Human test**

1. Start the mock identity provider script `grants-basic`. *Expect:* `iam.grant` events appear, marked attested, with the provider named as the source.
2. Run the demo agent using a token from that grant. Ask for the chain. *Expect:* the chain now begins at the grant; the grant-to-run edge says `credential`.
3. Run script `reassign-email`, which gives Alice's address to a new joiner dated today. Ask for last month's chain as of today. *Expect:* it still names Alice.
4. Ask who the address resolves to today. *Expect:* the new joiner. Both aliases are listed with their validity periods.
5. Register a demo agent with no owner. *Expect:* an orphan finding appears on its own.
6. Run script `owner-leaves`. *Expect:* a second orphan finding with reason "owner departed".
7. Run the access review question for the demo agent. *Expect:* permissions held, last used, and a never-used list.
8. Post an override that binds an unresolved identifier to a person. *Expect:* a `resolution.override` event naming you; the previous alias is superseded with your reason, not deleted.

### Stage 7. Coverage and time (M7)

**Delivers**

- The coverage manifest and `GET /v1/coverage`.
- Watermarks and a measured completeness horizon per source.
- A silence monitor against expected volume.
- Gap nodes in the chain query, with reasons. Provisional marking.
- The attestation question: a signed evidence pack with as-of time, watermarks, coverage and gaps.

**Automated tests**

- Stopping a connector for the silence window raises a silence finding.
- A pack produced inside a source's completeness horizon is marked provisional on the pack itself.
- A chain crossing an uncovered system contains a gap node with one of the four reasons.
- A late event changes today's chain and leaves yesterday's as-of answer unchanged.
- The manifest is versioned: a change produces a new version and old reports cite the old one.
- An attestation pack verifies with `audit-verify`.

**Outcome**

- Negative claims have a stated boundary. "No data" is always one of four named reasons.
- A source that went quiet looks different from an agent that stopped acting.
- Every answer is reproducible as of a time, and says when it is not yet final.

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-7.md`. The lab's silence window is 20 seconds, not two minutes, and its default horizon is 5 seconds. Stopping the connector means stopping the mock sources it reads, so both connectors go silent. After the `late-event` script the provider has been seen to deliver an hour late, so its measured horizon becomes an hour and new answers stay provisional that long; the checklist runs that script last.)*

**Human test**

1. `curl "$API/v1/coverage"`. *Expect:* one entry per lab source: what it emits, how it arrives, what it cannot see, its measured delay.
2. Run the demo task that writes to the "uncovered" demo system. Ask for the chain. *Expect:* a gap node labelled with its reason, in the chain, not missing from it.
3. Stop the mock identity provider connector for the lab's silence window (about two minutes). *Expect:* a silence finding for that source.
4. While it is stopped, request an attestation pack. *Expect:* the pack is marked provisional and names the source that is behind.
5. Restart the connector, wait past the horizon, request the pack again. *Expect:* not provisional. The first pack is still retrievable and unchanged.
6. Run script `late-event`, which delivers an hour-old record. Ask for the affected chain as of now and as of ten minutes ago. *Expect:* two different answers, both stable on repeat.
7. Verify the pack: `audit-verify --pack file`. *Expect:* pass, showing as-of time, watermarks and the manifest version.

### Stage 8. Effects and inferred edges (M8)

**Delivers**

- The outbox receiver for the collector, and class `record.effect`.
- A first vendor connector for a system of record.
- Linkers `native-reference`, `fingerprint` and `actor-time`, with confidence computed from competing candidates.
- A calibration job that scores inferred linkers against cases later proven by an exact edge.
- Supersession with correction findings.
- A demo service with an outbox table and a mock vendor in the lab.

**Automated tests**

- A late vendor record that contradicts an inferred edge produces a superseding edge, a correction finding, and an unchanged answer for the earlier as-of time.
- Outbox atomicity: a rolled-back transaction leaves neither the change nor the event.
- `actor-time` confidence falls as the number of candidates in the window rises.
- Chain confidence equals the weakest edge.
- Edges and aliases are append-only: an update or delete on either table is rejected.
- The calibration report lists each inferred linker with its measured accuracy.

**Outcome**

- The chain reaches the effect on a system of record, which completes the five node types.
- An inferred link is shown as inferred, with a number that was computed.
- Being wrong is handled in the open: superseded, both versions kept, corrections issued.

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-8.md`. The scripts are `deploy/lab/demo-outbox.sh`, `./demo-agent.sh --vendor echo|silent [--competing n]` and `./vendor.sh late-contradiction`. A correction is raised when something was reported on the old edge, so the checklist reads the chain before the contradiction arrives.)*

**Human test**

1. Run `lab/demo-outbox.sh --commit`. *Expect:* one `record.effect` event, and the row is in the demo database.
2. Run `lab/demo-outbox.sh --rollback`. *Expect:* no event and no row.
3. Run the demo agent against the mock vendor in `echo` mode (the vendor echoes the request id). Ask for the chain. *Expect:* the last edge says `native-reference`, exact.
4. Run it in `silent` mode with one candidate. *Expect:* the last edge says `actor-time`, with a confidence below 1.0, and the chain's weakest link equals it.
5. Run it in `silent` mode with `--competing 5`. *Expect:* a visibly lower confidence than step 4.
6. Note the time. Run script `late-contradiction`, which delivers a vendor record proving a different parent. *Expect:* a new edge that supersedes the old one with a reason, and a correction finding that cites any earlier finding built on it.
7. Ask for the chain as of the time noted in step 6. *Expect:* the old inferred edge, exactly as before.
8. Read the calibration report. *Expect:* an accuracy figure per inferred linker and the number of cases behind it.

### Stage 9. Retention, analytics, export (M9)

**Delivers**

- Retention evaluated at delete time, signed tombstones and legal holds.
- Sampling of execution classes at the collector by each class's published rule, with the rate carried into every derived figure.
- The Parquet projection and ClickHouse.
- Questions: drift, denials, standing versus just-in-time. Attributable coverage.
- SIEM export in OCSF.
- Re-identification grants, with two-person approval for the most sensitive fields.
- Chain and coverage pages.

**Automated tests**

- A delete under hold is refused. A delete without hold leaves a tombstone that `audit-verify` accepts.
- Control-class events are never sampled, at any volume.
- Every figure from sampled data shows its rate. A figure without one fails the build.
- Each question has a consequence configured; one without fails registration.
- Columnar and index answers agree on a fixed query set.
- An OCSF export validates against the OCSF schema for each mapped class.
- A re-identification needs its own grant, writes `audit.reidentify`, and for flagged fields needs a second approver.

**Outcome**

- All ten principles have a permanent guarding test, as listed in the plan.
- The cost controls cannot erode the guarantees: policy lives on the class and deletion is itself evidence.
- The executive number exists and is honest: attributable coverage shown with the count of declared gaps.

*(Amended 2026-10-07 for the lab as built. The exact commands are in `test/acceptance/stage-9.md`. The lab's data is minutes old, so the hold covers everything and the retention rule keeps the execution class for ten seconds. The columnar check is `auditd project`; ClickHouse is not part of the lab.)*

**Human test**

1. Place a hold on last week's lab data. Run the retention job with the lab's short retention. *Expect:* nothing under hold is deleted; the refusal is recorded.
2. Release the hold. Run the job again. *Expect:* segments removed and a signed tombstone naming what went, when, under which rule and by whom.
3. Run `audit-verify --tenant $TENANT`. *Expect:* pass, with the tombstone accounted for rather than reported as a hole.
4. Run a large `execution`-class load. Ask for a tool-usage rate. *Expect:* the figure shows its sampling rate beside it. Ask for a count of grants. *Expect:* exact, no rate.
5. Run the denials question after `lab/demo-agent.sh --deny --repeat 50`. *Expect:* an alert for the spike.
6. Run the demo agent with a tool it has never used. *Expect:* a drift alert for that agent only.
7. Ask for attributable coverage. *Expect:* a share and, beside it, the count of declared gaps. No single score.
8. Export a day to OCSF and run the bundled validator. *Expect:* pass.
9. Ask to decrypt a sensitive field with an ordinary read token. *Expect:* refused. With a re-identification grant on a two-person field: *Expect:* pending until a second tester approves, then served, with both names in `audit.reidentify`.
10. Open the chain page and the coverage page. *Expect:* observed, attested, derived and absent look different from one another on both.

## 4. Fresh deployment and testing by outside parties

> **Amended 2026-10-07.** The lab is now one binary with its default storage, not a set of containers. Docker is not needed. This replaces the earlier version of 4.1 to 4.5.

The aim is that someone who has never seen the code gets the same system, in the same state, every time, and can tell without help whether it works.

### 4.1 What makes it reliable

| Rule | Why |
| --- | --- |
| One versioned bundle per stage, with checksums | Testers know exactly what they ran, and a report names a version |
| One binary, `auditd`, runs every service role with SQLite and local directories. The collector is a second binary in the same bundle | Nothing to install, so the test covers the product and not the tester's setup |
| No source, no build tools, no container runtime, no cloud account | The same reason |
| A preflight script that refuses to start on a bad machine | Environment problems fail in the first minute with a clear reason |
| One command up, one command down, and down removes everything | Every run starts from nothing. No state leaks between testers |
| Seeding is scripted and can be run twice safely | A second run changes nothing |
| Health is checked by the scripts, not by waiting | "It did not start" and "it is slow" are told apart |
| A smoke test runs before any human test | A broken deployment is never mistaken for a product defect |
| Lab timings are compressed and printed at start | Nobody waits hours for a settle window or a completeness horizon |
| Every script writes to one log folder | A defect report always has the evidence attached |

### 4.2 What the team ships

```text
deploy/lab/
  .env.example            port, data directory, lab timings
  preflight.sh            checks the machine
  up.sh  down.sh          start with a health check; stop and remove all data
  seed.sh                 tenants, credentials, read grants and the collector's key; writes lab.env
  ctl.sh                  start, stop or kill ingest, the collector or the mock sources
  identity.sh             plays a script against the mock identity provider and agent registry
  demo-outbox.sh          a demo service that commits or rolls back a change with its outbox record
  vendor.sh               plays a script against the mock system of record
  fault-suite.sh          the stage 3 suite: a load, a fault, and the accounting check
  demo-agent.sh           a demo agent runtime and tool gateway that produce one chain
  smoke.sh                end-to-end check, under two minutes
  collect-logs.sh         bundles state and logs for a defect report
  selftest.sh             runs all of the above twice from clean; part of `make check`
test/acceptance/
  stage-0.md ... stage-9.md   the human tests, as checklists
  results-template.md
```

`make bundle` builds `dist/audit-lab-<version>-<os>-<arch>.tar.gz` holding the binaries, the scripts, the checklists and `SHA256SUMS`.

**What stands in for what**

| In the lab | Stands in for | From stage |
| --- | --- | --- |
| `data/evidence/`, a local directory | The evidence log in object storage | 1 |
| `data/anchor/`, a second directory | The customer-owned anchor for checkpoints | 1 |
| `data/trustgraph.db`, SQLite | PostgreSQL | 1 |
| `auditd all` | Ingest, sealer and later roles as separate services | 1 |
| `audit-sample` | A customer's service | 1 |
| `auditcol`, the audit collector | The collector beside the customer's services | 2 |
| `audit-sample mock`, with `data/mock/idp.jsonl` and `registry.jsonl` | An identity provider's and an agent registry's audit logs, which the service pulls | 6 |
| `data/mock/vendor.jsonl`, served by the same mock | A system of record's audit log of changes | 8 |
| `audit-sample outbox`, with `data/demo/demo.db` | A customer's service that keeps an outbox table in its own database | 8 |

**Lab assumptions, where the design still has open decisions.** The service owns the evidence store and a second directory plays the customer's anchor. The fail-closed defaults are the proposed set. When those decisions are made, update the lab to match and note it in the release.

**What the lab does not show.** A local directory makes each object read-only but cannot refuse a delete by someone with shell access; in production the bucket's object lock does. The verifier detects either. The PostgreSQL and S3 configurations are covered by the automated tests, not by the lab.

### 4.3 Machine requirements

| Need | Minimum |
| --- | --- |
| Operating system | macOS or Linux, on the architecture the bundle was built for |
| Disk | 1 GB free |
| Free ports | Four, set in `.env` (defaults 4318 for the collector, 4319 for ingest, 4320 for the read API, 4321 for the mock sources) |
| Network | None |
| Tools | `bash`, `curl`, `tar`. Nothing else |

### 4.4 Steps for a tester

**A. Get and check the bundle**

1. Receive the bundle and its `SHA256SUMS` by separate channels.
2. Put the archive in a new empty folder and check its checksum. Stop if it differs.
3. Unpack it and change into `deploy/lab/`.

**B. Prepare a clean machine**

4. Run `./down.sh` once, even on a first install. *Expect:* `lab: nothing left`.
5. Run `./preflight.sh`. Fix what it reports and run it again until it says `preflight: passed`.
6. Change the port in `.env` only if preflight said it is taken. Change nothing else.

**C. Start and seed**

7. Run `./up.sh`. *Expect:* the lab version, the lab timings, `service healthy` and `lab: up`. If the service is not healthy the script stops and prints the end of its log.
8. Run `./seed.sh`. *Expect:* the tenant ids, the collector running, and `lab: seeded`. Running it twice changes nothing.
9. Load the values: `source lab.env`.

**D. Prove the deployment before testing the product**

10. Run `./smoke.sh`. *Expect:* every line `ok` and `smoke: passed`, in under two minutes.
11. If smoke fails, do not start the human tests. Run `./collect-logs.sh` and report a deployment defect.

**E. Run the human tests**

12. Open `test/acceptance/stage-<n>.md` for the stage under test.
13. Follow the steps in order. Record pass or fail and paste the actual output in `results-template.md`.
14. On a failure, run `./collect-logs.sh` straight away, before anything else changes, and note the file name beside the step.
15. Do not repair, restart or reconfigure anything to get a step to pass. A step that needs help is a failed step.

**F. Reset and repeat**

16. Run `./down.sh`. *Expect:* `lab: nothing left`.
17. Repeat B to E once from clean. A stage is accepted only if two runs from clean give the same results.

**G. Report**

18. Send back `results-template.md` and any log bundles: the bundle version, operating system, both run outcomes, and for each failure the step, the expected result, the actual result and the log bundle.
19. Separately list anything that passed but was unclear. These count.

### 4.5 The production shape, for testers who should see it

Use this when the test is about the service as a customer would run it: PostgreSQL, S3 buckets with object lock, ingest and the sealer as separate processes.

1. Create a PostgreSQL database and two buckets with object lock: one for the evidence log, one that the tester owns for the anchor.
2. Set `TRUSTGRAPH_DB`, `TRUSTGRAPH_EVIDENCE` and `TRUSTGRAPH_ANCHOR`, and start `auditd ingest` and `auditd sealer` separately.
3. Create the tenant and emitter with `auditd tenant create` and `auditd emitter create`, and run the same stage checklists.
4. Give the tester the anchor bucket and `audit-verify`, so they check custody themselves.

### 4.6 When a stage is accepted

- The automated tests for the stage and all earlier stages pass in CI.
- The fault suite passes (from stage 3 on).
- Two outside testers, on two different operating systems, each complete two runs from clean with every "Expect" line holding.
- No open defect against a "Done when" condition in the plan.
- Unclear-but-passing items are either fixed or written into the release notes as known issues.

## 5. Open points for this guide

- [ ] Fix the proposed names in stage 0: script names, `audit-sample` flags, the `/v1/events` lookup path, default ports.
- [ ] Choose the lab timings (settle window, grace period, silence window, horizon) and print them in the release notes.
- [ ] Decide who signs lab bundles and where the public key is published. Until then a bundle carries checksums only.
- [ ] Decide whether the hosted staging cell is offered from stage 4 or only from stage 7.
- [ ] Update the lab assumptions in 4.2 once the design's open decisions are made.
