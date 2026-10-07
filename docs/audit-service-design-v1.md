# Audit Service: Design (v1)

As of 2026-10-07. Governing principles: [Asserted, Not Implied, note 12](https://claude.ai/artifact/Ag3RcoLpTPV59NizTeZ2fA). Section marks such as §02 refer to that note.

## 1. Summary

Build a hosted audit and trace service around one write-once evidence log in object storage, with every index, link and metric a view that can be rebuilt from it.

- **Two roles, two promises.** As an emitter contract: no audit event is silently lost. As an observer: the service attests receipt and non-alteration, and states how sure it is of every link between events.
- **Core plus packs.** A small mandatory event contract and a class registry are the platform. A domain pack adds classes, linkers and questions. Agents are the first pack; any service can emit into the same core.
- **Do not build the pipe.** Events travel as OTLP through an OpenTelemetry Collector distribution. Thin SDKs only build the event.
- **One source of truth.** The service acknowledges an event only after it is stored in the evidence log. Accepting events depends on object storage and nothing else.

## 2. The product

The service assembles one defensible account of what happened across systems it does not control.

**What a customer gets**

1. A contract and tooling for services to emit audit events that cannot be quietly dropped.
2. Day-one coverage from pull connectors to identity providers and vendor audit logs, with no instrumentation.
3. Chains: events from different systems joined into one account, each link carrying its method and confidence.
4. A fixed set of questions per domain, each tied to an alert, a deadline or an investigation.
5. Proof: signed checkpoints the customer can verify without trusting the service.

**Who uses it.** Security and GRC teams for investigations, access reviews and attestations. Platform teams for coverage. Service teams for their own events. Executives for one number: the share of effects that trace to a named human.

**First domain: agents.** The agent chain has five node types: grant, agent identity, run, tool call, and effect on a system of record. No existing vocabulary models these, which is why agents come first.

**What it is not.** Not a SIEM: it keeps custody and meaning, and exports rows to one. Not a policy engine: it never gates an action. Not a tracing product: it retains for years and never samples evidence.

## 3. What the principles require

Each principle becomes one concrete requirement on the design.

| § | Principle | Requirement |
| --- | --- | --- |
| 01 | Core contract, typed extensions, no unclassified events | A class registry holding schema, owner, retention, sampling and fail-closed flag. Ingest refuses an event with no registered class |
| 02 | Nothing is lost | Local durable write before the action for fail-closed classes. A sequence number per emitter instance and class. Outbox capture for the classes that deserve it |
| 03 | Edges are claims | Links stored as records with method, confidence and evidence. The chain is a query, never a stored object |
| 04 | Receipt, not truth | Sign and hash on ingest. Four source classes shown distinctly: observed, attested, derived, absent |
| 05 | Identity is resolved | Entities for principals, resources and permissions. Aliases valid for a period. Every agent has a human owner or raises a finding |
| 06 | Time is a dimension | Three clocks. Chains amend and never mutate. Every answer is as-of, with a per-source completeness horizon |
| 07 | Coverage is drawn | A versioned coverage manifest per tenant. Gaps shown with a reason. Silence monitored |
| 08 | Evidence is not sampled | Retention class split at the edge. Deletion is a signed tombstone. Legal hold overrides retention |
| 09 | Reading is audited | Scoped, time-boxed read grants. Every query is an event. Re-identification is a separate grant. Staff access is visible to the tenant |
| 10 | The surface answers | Questions shipped per pack, each with a consequence attached |

## 4. Points the principles leave to design

Eight questions are not settled by the note. Each is answered here and used below.

| Question | Answer |
| --- | --- |
| If ingest refuses an event, is that a loss? | No, but it leaves a sequence hole. Each refusal is recorded as a platform event with the emitter, sequence number and reason, so the hole is explained |
| Can a crash lose events without trace? | For fail-open classes, yes: the last events not yet handed to the collector. Fail-closed and outbox classes cannot. This is stated, not hidden |
| What does fail-closed record? | Intent before the action, outcome after. Outbox capture collapses the two into one atomic record |
| Where do resolved ids live if events are never edited? | In the index, which is a view. The evidence keeps only what the source wrote. Re-resolution rewrites the view, never the evidence |
| Is a gateway a weak source? | A blind network tap is. An application gateway that knows the agent and its grant is an instrumented service and emits classed events like any other |
| Who is in the customer's critical path? | The local collector, for fail-closed classes. The hosted service never is |
| Who verifies the service itself? | The customer. Checkpoints are copied to storage they own, and the verifier is published as source |
| How are tenants isolated? | A storage prefix and a key per tenant. A tenant belongs to one cell: one region's ingest, bucket and database |

## 5. Candidate designs

Four designs were compared. They differ on one question: where the truth lives.

### A. Reuse the telemetry stack

OpenTelemetry SDKs and collectors send audit events as logs into an existing observability backend.

- **Truth lives in** the observability store.
- **Strength.** Nothing new to run. Every language is already covered.
- **Breaks at.** The pipeline drops under pressure by design. Retention is days. No custody, no stored links, no as-of.

### B. Streaming log at the centre

SDKs publish to a message broker. Stream processors enrich, join and write to a lake and a search cluster.

- **Truth lives in** broker topics, then the lake.
- **Strength.** High throughput and mature tooling. Many consumers can subscribe.
- **Breaks at.** The broker is a second system to keep alive on the write path. Joins made in the stream are not stored claims and cannot be superseded. Late events from sources six hours behind fall outside join windows.

### C. Transactional database ledger

Collectors post to an API that writes each event as a hash-chained row in a relational database. Links and entities are tables beside it.

- **Truth lives in** database rows.
- **Strength.** Simplest to build and reason about. Transactions make links easy.
- **Breaks at.** Accepting events depends on the database being up. A hash chain per row forces one serial writer per chain. Write-once is enforced by convention, not by the store.

### D. Evidence log with rebuildable views

Events arrive as OTLP at a stateless gateway that writes immutable segments to write-once object storage. A sealer hashes and signs. Index, columnar store, links and entities are views fed from sealed segments.

- **Truth lives in** segment files under object lock.
- **Strength.** The write path has one dependency. Every view can be dropped and rebuilt. Better linking logic re-runs over the evidence.
- **Breaks at.** Acknowledgement is slower than a database write, because segments are batched. Views lag the log by the sealer's delay.

### Comparison

| Test | A. Telemetry reuse | B. Streaming | C. Database ledger | D. Evidence log |
| --- | --- | --- | --- | --- |
| §01 Refuse unclassified | Fails | Possible | Passes | Passes |
| §02 Nothing lost, gaps provable | Fails | Partial | Partial: ingest tied to database | Passes |
| §03 Stored, supersedable edges | Fails | Fails | Passes | Passes |
| §04 Receipt custody | Fails | Partial | Partial: store is mutable | Passes |
| §05 Time-scoped identity | Fails | Partial | Passes | Passes |
| §06 As-of, amend not mutate | Fails | Fails for stream joins | Passes | Passes |
| §07 Coverage as data | Fails | Partial | Passes | Passes |
| §08 Class-split retention, tombstones | Fails | Partial | Partial | Passes |
| §09 Audited reads | Fails | Not addressed | Passes | Passes |
| §10 Questions per pack | Not addressed | Not addressed | Passes | Passes |
| Write path dependencies | Backend | Broker | Database | Object storage |
| Scale ceiling | High | High | Low | High |
| Parts to operate | Fewest | Most | Few | Few |

**Decision: D.** It is the only design that passes every principle without a scale ceiling. It borrows A's transport and collector, and C's relational model for links and entities, as views.

## 6. Final design

```text
 PRODUCER ENVIRONMENT
 +----------------+  +----------------+  +----------------+  +------------------+
 | Thin SDK       |  | Outbox table   |  | stdout lines   |  | Gateway/mesh tap  |
 | builds the     |  | atomic with    |  | long tail of   |  | breadth only,     |
 | classed event  |  | the change     |  | services       |  | volume-limited    |
 +-------+--------+  +-------+--------+  +-------+--------+  +---------+--------+
         |                   |                   |                     |
         v                   v                   v                     v
 +--------------------------------------------------------------------------------+
 | COLLECTOR (OpenTelemetry Collector distribution, sidecar or node agent)        |
 | durable spool - validate - redact - sign - batch - retry - backpressure        |
 | local acknowledgement = written to disk                                        |
 +----------------------------------------+---------------------------------------+
                                          | OTLP, at least once
 HOSTED SERVICE                           v
 +----------------------------------------------------+  +-----------------------+
 | INGEST GATEWAY (stateless)                         |  | PULL CONNECTORS       |
 | authenticate - validate class - write segment      |  | identity provider,    |
 | acknowledge only after the write                   |  | cloud, vendor logs    |
 +------------------------+---------------------------+  +-----------+-----------+
                          |                                          |
                          v                                          v
 +================================================================================+
 | EVIDENCE LOG: write-once segments in object storage. The only source of truth. |
 +========================================+=======================================+
                                          v
 +--------------------------------------------------------------------------------+
 | SEALER: order - dedupe - sequence check - hash tree - signed checkpoint        |
 +----------------------------------------+---------------------------------------+
                                          v
 +--------------------------------------------------------------------------------+
 | VIEWS (rebuildable)                                                            |
 |  Hot index       Columnar store     Edges and entities     Coverage            |
 |  point lookups   wide scans         packs write these      holes, lag, silence |
 +----------------------------------------+---------------------------------------+
                                          v
 +--------------------------------------------------------------------------------+
 | ACCESS: scoped grants - every query recorded - questions - export - proofs     |
 +--------------------------------------------------------------------------------+

 CONTROL PLANE (beside all of it): tenants, emitter credentials, class registry,
 coverage manifest, retention rules, legal holds, read grants, keys.
```

### 6.1 Event contract and class registry (§01)

Every event carries the same core, whatever emitted it.

```text
Core, set by the emitter
  id                          unique at the source; the idempotency key
  class, class_version        registered; an unregistered class is refused
  tenant, source_id
  emitter_instance, emitter_seq   monotonic per instance and class
  event_time                  the source's claim
  principal[]                 actor chain as the source wrote it: human, agent, sub-agent
  action, outcome             attempted | allowed | denied | succeeded | failed
  resource                    as the source wrote it
  authority                   permission, credential id or approval relied on
  correlation                 trace context, chain id, request id
  extension{}                 typed by the class schema
  payload_ref, payload_hash, redactions[]

Stamped at ingest
  source_class                observed | attested
  retention_class, fail_closed    copied from the class at that version
  receipt_time, ingest_seq
  segment, leaf_hash          position in the evidence log
```

A **class** is a registry entry: schema for the extension, owner, retention class, sampling policy, fail-closed flag and sensitive fields. Rules:

- Adding a class is a reviewed change. Adding a field is additive forever. Removing a field is a new class version.
- SDK constructors are generated from the registry, so code cannot build an unclassified event.
- A validator runs in the emitting team's build, so a refusal is seen before shipping.

**Vocabulary.** The envelope uses CloudEvents attribute names where they exist. Classes map to OCSF where OCSF has a class, and export uses that mapping. Agent runs, delegated grants and tool calls under borrowed authority live in the service's own namespace, because nothing else models them.

### 6.2 Emission layer

Meaning is separated from transport. The SDK knows what an event means. The collector does everything hard, once.

| Source | Sees | Cannot see | Use for | Source class |
| --- | --- | --- | --- | --- |
| Thin SDK | Business meaning: who, what, under which authority | Anything it was not asked to emit | Most classes | observed |
| Outbox table | Exactly what the service committed | Anything outside a transaction | Money movement, permission changes, irreversible actions | observed |
| Pull connector | What the vendor's audit log exposes, on the vendor's delay | What the vendor does not log | Identity providers, cloud, vendor systems | attested |
| Gateway or mesh tap | Requests on the wire | Authority, intent, meaning | Breadth where nobody will instrument | observed |
| stdout convention | Structured lines any language can write | Order and durability are weak | Services that will never take an SDK | observed |

- **Thin SDK.** About 200 lines per language. It builds the event, stamps correlation context and the sequence number, and hands it to the local collector. No batching, retry, signing or compression.
- **Collector.** An OpenTelemetry Collector distribution with added components for validation, redaction, signing and a disk-backed queue. One implementation serves every language.
- **Transport.** OTLP from SDK to collector and from collector to ingest. A customer already running collectors can point one at the service.

### 6.3 Delivery and completeness (§02)

Responsibility for an event passes forward only on a confirmed write.

1. The SDK builds the event and sends it to the local collector.
2. The collector writes it to its disk queue and acknowledges. A fail-closed emit returns only now.
3. The collector validates, redacts, signs and sends a batch to ingest.
4. Ingest validates the class and writes the batch as one immutable segment.
5. Ingest acknowledges only after the write. The collector then trims its queue.
6. The sealer orders the segment, drops duplicates by id, checks sequences, hashes and signs.
7. Views read sealed segments by cursor.

**Fail-open and fail-closed belong to the class.** A fail-closed class blocks on the local disk write, which is fast, and never on the network. If the collector cannot persist the record, the business action does not proceed. A fail-open class is handed off without waiting.

**Completeness is measured.** The sealer rebuilds each emitter's sequence per class and reports the holes after a grace period. Three records explain a hole: a refusal (ingest rejected it), a drop (the collector shed a fail-open event under pressure, with a count), or nothing, which is a loss finding. Emitters send a heartbeat with their last sequence number, so a quiet emitter and a dead one look different.

**Outbox.** For the classes that deserve it, the service writes the event into its own database in the same transaction as the change. A relay reads the table and forwards it. Record and reality commit together.

### 6.4 Evidence log and integrity (§04)

The claim is narrow: this record arrived from this source at this time and has not been altered since.

- **Segments.** Immutable files under object lock, grouped by tenant and retention class.
- **Hashing.** Each segment's events form a hash tree. Segment roots are chained per tenant. Any one event has a short proof of inclusion.
- **Checkpoints.** The sealer signs the chain head with a per-tenant key and copies it to storage the customer owns.
- **Emitter signatures.** The collector signs each batch with a key enrolled for that emitter, which shows who authored the events.
- **Verifier.** A published tool checks segments against checkpoints. The customer runs it.
- **Four classes, never merged.** Observed, attested, derived and absent are shown differently on every screen and export.

An event is **accepted** once stored and acknowledged, and **sealed** once inside a signed checkpoint. The delay between the two is published.

### 6.5 Stores and views

Three stores, each doing one job. Only the first holds truth.

| Store | Job | Holds truth? |
| --- | --- | --- |
| Evidence log | Custody: segments, checkpoints, tombstones | Yes |
| Hot index | Point lookups by principal, resource, class and time. Edges, entities, coverage state | No, rebuildable |
| Columnar store | Wide scans and analytics for the questions | No, rebuildable |

Audit queries are mostly point lookups with rare wide scans, which is why these are separate stores.

### 6.6 Edges, identity and time (§03, §05, §06)

```text
Edge      a claim, never edited
  from_event, to_event
  type                authorised-by | acted-as | on-behalf-of | caused | targeted
  method              propagated-id | native-reference | credential | fingerprint | actor-time
  confidence, evidence{}
  asserted_at, asserted_by
  supersedes, supersede_reason

Entity    principal | resource | permission
  id, kind

Alias     a claim, never edited
  entity, system, external_id
  relation            same-as | owned-by
  confidence, source
  valid_from, valid_to
  asserted_at, supersedes, supersede_reason
```

- **The join ladder.** One linker per method. Engineering effort goes into climbing from inferred joins to propagated identifiers, not into guessing better.
- **Correlation convention.** W3C trace context inside a run, plus one governance chain id carried on every hop and passed into each integration call as its request id or idempotency key.
- **Graph, not tree.** A run is one node. A grant issued months earlier can be its parent.
- **Chain assembly.** Start from an event and an as-of time. Walk the edges valid at that time. Where none exists, insert a gap node from the coverage manifest. Return each node's source class, each edge's method and confidence, the weakest link, and the watermark per source.
- **Confidence.** A chain's confidence is its weakest edge. For actor-and-time joins it is computed from the number of competing candidates.
- **Identity.** Resolution keeps the raw identifier forever and binds it for a period. A reassigned email does not move last year's actions. An agent with no human owner is a finding raised unprompted.
- **Amend, never mutate.** A late event or a better join adds a new edge that supersedes the old one with a reason. Both are kept. Anything reported on the old edge gets a correction that cites it.
- **Provisional answers.** An answer inside any source's completeness horizon is marked provisional on the artifact itself.

### 6.7 Coverage (§07)

- **Manifest.** Per tenant and versioned: for each system, what it emits, how it arrives, what it cannot tell you, and its measured delay.
- **Holes with reasons.** No audit interface, not enabled, retention expired, or out of contracted scope.
- **Silence.** Expected volume per source per hour is baselined. Quiet raises an alert.
- **Sequence holes** from §6.3 feed the same view.

### 6.8 Retention (§08)

| Retention class | Policy |
| --- | --- |
| control | Kept whole. Never sampled |
| execution | Sampled and tiered by a versioned, published rule |
| payload | Referenced and hashed, redacted at the collector. Shortest retention |
| derived | Recomputable. Discarded freely |

The class is assigned at the collector, before any cost decision. Deletion writes a signed tombstone naming what went, when, under which rule and by whom. Retention is evaluated at delete time, so a legal hold overrides it. Any figure built on sampled data carries its sampling rate.

### 6.9 Read access (§09)

- **Scoped, time-boxed grants.** A service team sees its own events. An auditor sees a scope and a period. No one has standing access to everything.
- **Every query is an event** in the same tenant's log: who asked what, over which scope, under which grant. The query class is fail-closed, so an unrecorded read is not served.
- **Re-identification is separate.** Fields marked sensitive are encrypted at the collector. Decrypting one needs its own grant, is its own event, and for the most sensitive fields needs two people.
- **Staff access** by the service's own engineers uses the same path and appears in the tenant's view without their asking.

### 6.10 Questions and packs (§10)

A pack is the unit of extension. It contains classes, linkers, resolvers and questions. A question ships only with a consequence attached.

| Agent pack question | Consequence |
| --- | --- |
| Incident: chain from an effect back to the authorising human | Investigation path |
| Access review: permissions held, last used, never used | Quarterly report |
| Standing versus just-in-time grants | Tracked number |
| Orphans: agents with no owner, no activity or a departed owner | Alert |
| Drift: an agent acting outside its own history | Alert |
| Denials: refusal rate by agent and policy | Alert |
| Attestation: evidence pack for a period and scope, gaps stated | Dated deliverable |

**Executive number.** Attributable coverage: the share of observed effects that resolve to a complete chain ending in a named human. It is shown with the count of declared gaps, never as a single score.

**Extension points**

| Contract | Add one when | It provides |
| --- | --- | --- |
| Class | A new kind of event must be recorded | Schema and policy in the registry |
| Connector | A new external system must be covered | Classed events and a manifest entry |
| Resolver | A new identity space appears | Aliases with a validity period |
| Linker | A new way to join is available | Edges with method, confidence, evidence |
| Question | A new obligation exists | An as-of query and its consequence |

A service with no pack still gets the contract, completeness accounting, search, export and proofs.

### 6.11 Failure modes

| What fails | What happens | Outcome |
| --- | --- | --- |
| Service crashes mid-action, outbox class | Change and record roll back together | Nothing lost |
| Service crashes after a fail-closed emit | Intent is recorded; no outcome follows | Visible as an attempt without outcome |
| Service crashes before handing off fail-open events | The last events vanish with the process | **Lost without trace.** Accepted only for fail-open classes |
| Collector is down | Fail-closed emits refuse; fail-open emits are dropped and counted when it returns | Recorded |
| Network or ingest is down | Collector spools and retries. Missing heartbeats raise a silence alert | Nothing lost until the spool fills |
| Spool fills | Fail-open events shed with a drop record. Fail-closed emits refuse | Loss is counted |
| Ingest crashes before the segment is written | No acknowledgement, so the collector resends | Nothing lost |
| Acknowledgement lost in transit | Collector resends. Sealer drops the duplicate by id | Nothing lost or doubled |
| Object storage unavailable | Ingest refuses batches. Collectors spool | Nothing lost |
| Sealer is down | Events accepted but not sealed. Lag is visible | Proofs delayed |
| Database is down | Ingest continues. Sealing and queries pause | Nothing lost |
| A view is corrupted | Drop and rebuild from segments | Nothing lost |
| A linker has a bug | Replay. New edges supersede the wrong ones | Corrections recorded |
| An unclassified event arrives | Refused. A refusal record explains the sequence hole | Emitter is told |
| A stored segment is altered | Object lock refuses. If bypassed, the checkpoint no longer matches | Detected |
| A source's clock is wrong | Receipt time comes from ingest. Skew is recorded, never corrected | Flagged |

## 7. Decisions that cannot be taken back

1. **The core contract, the class registry and the correlation convention.** Other teams' code carries all three. Refusing unclassified events starts on day one.
2. **The identity binding model.** Aliases are time-scoped claims from the first record.

## 8. Open decisions

> **Decided 2026-10-07.** The service ships as one binary that runs every role. With no settings it keeps the evidence log and the anchor in local directories and the views in SQLite, so it can be tested with nothing else installed. Production configures S3-compatible storage with object lock and PostgreSQL. Nothing above changes: the evidence log is still the only source of truth, ingest still depends on it alone, and every view is still rebuildable.

- [ ] **Whose bucket holds the evidence?** The service's, or one the customer owns. A customer-owned bucket puts the truth in their account.
- [ ] **Collector placement.** One per machine by default, a sidecar on shared machines. Serverless functions need a direct path, which is weaker.
- [ ] **Which classes are fail-closed by default?** Proposed: grants, revocations, denials, approvals, irreversible actions, and audit queries.
- [ ] **Acknowledgement delay.** Longer batching means fewer segments and lower cost, and a longer window in the collector's spool.
- [ ] **Who may author packs?** The service team first. Customer-authored linkers need sandboxing.
- [ ] **Do you own the agent runtime and tool gateway?** If not, those sources are attested, not observed, and the first agent chain is harder.
- [ ] **Erasure of personal data.** Proposed: encrypt personal fields with a per-subject key before hashing, and destroy the key to erase.
