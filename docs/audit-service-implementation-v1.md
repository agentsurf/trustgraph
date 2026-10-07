# Audit Service: Implementation Plan (v1)

As of 2026-10-07. Implements `audit-service-design-v1.md`. Section marks such as §02 refer to the governing principles note.

## 1. Summary

> **Amended 2026-10-07.** One binary must run everything for testing, so the default database is SQLite and the default evidence store is a local directory. PostgreSQL and S3-compatible storage are the production configuration. Changed lines are marked *(amended)*.

Write the service in Go, carry events as OTLP through an OpenTelemetry Collector distribution, and store them in write-once object storage with a relational database as the first index. *(amended)* By default that is a local directory and SQLite, so a single binary works with nothing else installed. Production configures S3-compatible storage with object lock and PostgreSQL.

- **Three things you build:** thin SDKs, a few collector components, and one server binary with four roles.
- **Nothing to run for testing:** *(amended)* one `auditd` binary with SQLite and a local evidence directory. **Two things you run in production:** object storage and PostgreSQL. A columnar engine arrives with the analytics questions.
- **Not in the stack:** a message broker, a graph database, a custom wire protocol, a hand-written agent.
- **Ten milestones.** Any service can use the product after milestone 4. The agent pack is milestones 5 to 8.

## 2. Stack decisions

| Decision | Options considered | Pick | Why |
| --- | --- | --- | --- |
| Server language | Go, Rust, Java or Kotlin | **Go** | Collector components must be Go, so one language covers collector and server. Static binaries, cheap concurrency |
| Wire protocol | OTLP, custom protobuf over HTTP, CloudEvents over HTTP | **OTLP**, one log record per event | Every language and platform already speaks it. Customers can point existing collectors at the service |
| Collector | OpenTelemetry Collector distribution, hand-written agent, Fluent Bit or Vector | **Collector distribution** built with the collector builder, plus your own Go components | Receivers, queueing and operations knowledge already exist. You add only validation, redaction, signing and the export to ingest |
| SDK shape | Thin emitter per language, full SDK per language, OpenTelemetry Logs SDK as is | **Thin emitter**, generated from the class registry | About 200 lines each. The default OpenTelemetry export path batches and can drop, so the emit call is your own |
| First SDK languages | Go, Python, TypeScript, Java | **Python and TypeScript**, then Go, then Java | Agent frameworks are mostly Python and TypeScript |
| Evidence log | Object storage segments, Kafka or Redpanda, NATS JetStream, PostgreSQL rows | **S3-compatible object storage with object lock** in production; **a local directory** by default *(amended)* | One dependency on the write path. Write-once enforced by the store. No broker to operate. The directory store writes each object once and makes it read-only; it cannot stop someone with shell access, which the verifier detects |
| Segment format | Line-delimited canonical JSON, Protobuf, Parquet | **Canonical JSON lines, compressed** | An auditor can read and re-hash it with any tool |
| Hash input | Canonical JSON (RFC 8785), deterministic Protobuf, CBOR | **Canonical JSON** | Stable across languages. Protobuf encoding is not canonical |
| Tamper evidence | Hash chain per event, hash tree per segment with chained roots, external transparency log | **Hash tree per segment, chained roots, signed checkpoints** | No single serial writer. Short inclusion proofs. One signature per checkpoint |
| Signing | Ed25519 with cloud key service, HMAC, customer-held key | **Ed25519 behind a `Signer` interface** | Swappable for a customer-held key |
| Emitter signature | One signature per batch, one per event | **One Ed25519 signature per event** *(amended at stage 2)* | A batch signature cannot be checked later from stored events, because a batch is split across segments and refused events are absent. A per-event signature stays verifiable from the stored line alone |
| Sensitive fields | Hash, tokenise, encrypt | **Sealed to a per-tenant X25519 key at the collector** *(added at stage 2)* | The collector can encrypt and cannot decrypt. Opening a value needs the private key, under its own grant |
| Hot index, edges, entities | PostgreSQL, SQLite, ClickHouse, OpenSearch, ScyllaDB | **SQLite by default, PostgreSQL in production** *(amended)* | Point lookups and recursive queries for chains on both. The same SQL runs on each, so validity is two columns, not a range type, and partitioning is a PostgreSQL-only addition. It is a view, so the choice is reversible. *Trigger to revisit:* index writes fall behind the sealer |
| Columnar store | Parquet files with ClickHouse, Parquet with DuckDB, a customer's warehouse | **Parquet in object storage, ClickHouse to query** | Added at milestone 9. Files are written from the evidence log, so the engine can change |
| Outbox capture | A small Go relay polling the outbox table, Debezium, database logical replication | **Go relay**, shipped as a collector receiver | No extra runtime. Teams that already run Debezium can feed the collector from it |
| Class registry format | YAML files in a repository, database-only, a schema registry product | **YAML in a repository, compiled into the database** | Adding a class is a reviewed change. SDK code is generated from the same files |
| Semantic vocabulary | Own taxonomy, OCSF, CloudEvents | **CloudEvents names for the envelope, OCSF mapping per class, own namespace for agent classes** | Shortens security reviews and SIEM export. Keeps the agent vocabulary yours |
| API | REST, gRPC, GraphQL | **REST on `net/http`** with an OpenAPI file | The surface is named questions and point lookups |
| Database access and migrations | `pgx` with `sqlc`, `database/sql`, an ORM; `goose`, `golang-migrate` | **Plain SQL through `database/sql`, with `pgx` and a pure-Go SQLite driver; `goose`** *(amended)* | One set of queries for both engines, and no C compiler needed to build. As-of and recursive queries fight an ORM |
| Pack mechanism | Go interfaces compiled in, out-of-process plugins, WebAssembly | **Compiled in** | *Trigger:* customers authoring their own linkers |
| Tenancy | Database per tenant, shared tables with row-level security | **Shared tables, storage prefix and key per tenant. Row-level security on PostgreSQL** *(amended)* | Simplest to operate. A tenant maps to one cell. Every query also filters by tenant, which is the only guard on SQLite |
| Identifiers | UUIDv7, ULID | **UUIDv7** | Time-ordered, generated at the source |
| UI | None, server-rendered templates, single-page app | **API and CLI first, then server-rendered pages** | First users need the chain view, coverage and exports |

### To verify in a spike before milestone 2

> **Spike result, 2026-10-07.** Run against a stock collector v0.162.0 with the OTLP receiver, the `file_storage` extension with `fsync: true`, and an exporter with a persistent `sending_queue`. With ingest down, every acknowledged event arrived after `kill -9` and restart: 20 of 20 sent in one request, and 36 of 36 sent one at a time with the kill landing mid-stream. With a queue of 3, the fourth emit was answered `503 sending queue is full`. Both behaviours hold, so no write-ahead receiver is needed. Two conditions: no `batch` processor in the pipeline, because it acknowledges before the queue write; and `block_on_overflow: false`, so a full queue answers at once. `test/e2e` repeats the check on every change.

The design depends on one collector behaviour: a successful local response must mean the event is on disk. Check, under `kill -9`, that the collector's file-backed queue with sync-to-disk enabled gives that guarantee, and that a full queue returns an error to the caller. If it does not, add a small receiver component of your own that writes a write-ahead file before responding. The rest of the design is unchanged either way.

## 3. Repository layout

```text
registry/                  class definitions (YAML), one file per class
  core/  platform/  agent/
cmd/
  auditd/                  server: ingest | sealer | worker | api
  audit-verify/            customer-run verifier
  audit-lint/              validates events and class files in CI
  audit-gen/               generates SDK constructors from the registry
collector/                 collector distribution
  builder.yaml
  processor/auditvalidate/     class check against cached registry
  processor/auditredact/       redaction, sensitive-field encryption
  exporter/auditexport/        batch signing, send to ingest, trim on ack
  receiver/outbox/             outbox table relay
internal/
  contract/                core event type, canonical JSON, OTLP mapping
  registry/                load and version classes
  segment/                 write, read, hash tree
  seal/                    ordering, dedupe, sequence check, checkpoints
  view/                    cursor loop; index, columnar, coverage projections
  pack/                    Connector, Resolver, Linker, Question interfaces
  pack/agent/              agent pack
  chain/                   as-of chain query, gap insertion
  access/                  read grants, query events, re-identification
  retention/               policy at delete time, tombstones, holds
  api/
sdk/python/  sdk/typescript/  sdk/go/
migrations/
test/fault/                fault-injection suite
```

## 4. Contracts

### 4.1 A class definition

```yaml
class: agent.tool.call
version: 1
owner: agent-platform
retention_class: control
fail_closed: true
sampling: none
ocsf: null                     # own namespace
extension:
  tool:          {type: string, required: true}
  integration:   {type: string, required: true}
  decision:      {type: enum, values: [allowed, denied], required: true}
  arguments:     {type: payload_ref}
sensitive: [arguments]
```

### 4.2 Event to OTLP

| Core field | OTLP log record |
| --- | --- |
| `class`, `class_version` | Event name; attribute `audit.class_version` |
| `id` | Attribute `audit.id` |
| `emitter_instance`, `emitter_seq` | Resource attribute `service.instance.id`; attribute `audit.seq` |
| `event_time` | Timestamp |
| `principal`, `action`, `outcome`, `resource`, `authority` | Attributes `audit.principal`, `audit.action`, `audit.outcome`, `audit.resource`, `audit.authority` |
| Trace context | Trace id and span id fields |
| Chain id, request id | Attributes `audit.chain_id`, `audit.request_id` |
| `extension` | Body |
| `source_id` | Resource attribute `service.name` |

Attribute names are proposals to freeze in milestone 0.

### 4.3 SDK surface

```python
# generated from registry/agent/tool.call.yaml
audit.agent_tool_call(
    principal=[user, agent], resource=target, authority=grant_id,
    outcome="attempted", tool="crm.update", integration="salesforce",
    decision="allowed", arguments=payload_ref)
# fail-closed class: returns after the collector has the event on disk, or raises
```

The SDK does five things: build, stamp sequence and correlation, post to the local collector, wait if the class is fail-closed, count drops if it is not.

### 4.4 Pack interfaces

```go
type Connector interface {             // pull sources
    Manifest() SourceManifest
    Run(ctx context.Context, cur Cursor, emit func(Event) error) error
}
type Resolver interface {              // writes aliases
    Name() string; Version() string
    Resolve(ctx context.Context, ev Event, r Reader) ([]Alias, error)
}
type Linker interface {                // writes edges; one per join method
    Method() string; Version() string
    Link(ctx context.Context, ev Event, r Reader) ([]Edge, error)
}
type Question interface {              // named, as-of, with a consequence
    Name() string
    Consequence() Consequence          // alert | report | pack
    Answer(ctx context.Context, p Params, asOf time.Time) (Answer, error)
}
```

`Reader` is read-only. A pack writes only through its return values.

## 5. Storage

### 5.1 Evidence log layout

```text
t/<tenant>/seg/<retention_class>/<yyyy>/<mm>/<dd>/<hh>/<uuidv7>.jsonl.zst
t/<tenant>/ckpt/<checkpoint_seq>.json        signed chain head
t/<tenant>/tomb/<uuidv7>.json                signed tombstones
```

- One segment holds one tenant and one retention class, so retention removes whole files.
- A segment line is the event as received plus `receipt_time`, `source_class` and the emitter batch signature.
- Ingest writes with a create-only condition, so a segment is never overwritten.
- The sealer finds segments by listing in key order and seals only those older than a short settle window.

### 5.2 Sealing

For each unsealed segment, in order: hash each line, build the tree, compute `root = H(previous_root, tree_root, segment_key)`, record duplicates by event id, update each emitter's sequence state, write the manifest row, then sign and publish a checkpoint. Duplicates stay in the immutable segment and are marked in the manifest; views skip them.

### 5.3 Database schema

Every table has `tenant_id`, and on PostgreSQL row-level security. All are views of the evidence log except the control-plane tables marked (cp).

*(amended)* The listing below is the PostgreSQL shape the plan started from. The migrations in `migrations/` are the source of truth: they use types both engines share (text for ids, hashes and timestamps; two columns in place of a range), and add tables the sealer needs to mark duplicates.

```sql
create table classes (                                   -- (cp) compiled from registry/
  class text, version int, owner text, retention_class text,
  fail_closed bool, sampling jsonb, schema jsonb, sensitive text[], ocsf text,
  primary key (class, version));

create table segments (
  tenant_id uuid, segment_key text, retention_class text,
  first_ingest_seq bigint, last_ingest_seq bigint,
  tree_root bytea, chain_root bytea, sealed_at timestamptz,
  primary key (tenant_id, segment_key));

create table checkpoints (
  tenant_id uuid, seq bigint, chain_root bytea, signature bytea, key_id text,
  signed_at timestamptz, primary key (tenant_id, seq));

create table events_idx (
  tenant_id uuid, id uuid, class text, class_version int,
  source_id text, source_class text, retention_class text,
  emitter_instance text, emitter_seq bigint,
  event_time timestamptz, receipt_time timestamptz, ingest_seq bigint,
  principal_raw jsonb, resource_raw text, authority_raw text,
  principal_id uuid, resource_id uuid, permission_id uuid,   -- resolved; rewritten on re-resolution
  action text, outcome text, chain_id text, trace_id text, request_id text,
  segment_key text, line int, leaf_hash bytea,
  primary key (tenant_id, id, receipt_time)
) partition by range (receipt_time);

create table emitter_seq (                               -- completeness, §02
  tenant_id uuid, emitter_instance text, class text,
  contiguous_through bigint, holes int8multirange, last_heartbeat timestamptz,
  primary key (tenant_id, emitter_instance, class));

create table edges (
  id uuid primary key, tenant_id uuid, from_event uuid, to_event uuid,
  type text, method text, confidence real, evidence jsonb,
  asserted_at timestamptz, asserted_by text,
  supersedes uuid references edges(id), supersede_reason text);

create table entities (id uuid primary key, tenant_id uuid, kind text);

create table aliases (
  id uuid primary key, tenant_id uuid, entity_id uuid, system text, external_id text,
  relation text, confidence real, source text, valid tstzrange,
  asserted_at timestamptz, supersedes uuid references aliases(id), supersede_reason text);

create table sources (                                   -- (cp) coverage manifest, versioned
  tenant_id uuid, source_id text, version int, emits jsonb, transport text,
  cannot_see jsonb, gap_reason text, expected_per_hour real,
  completeness_horizon interval, primary key (tenant_id, source_id, version));

create table watermarks (tenant_id uuid, source_id text, complete_through timestamptz,
                         primary key (tenant_id, source_id));
create table cursors    (view text, tenant_id uuid, segment_key text,
                         primary key (view, tenant_id));
create table read_grants(id uuid primary key, tenant_id uuid, grantee text, scope jsonb,   -- (cp)
                         not_before timestamptz, expires_at timestamptz, granted_by text);
create table holds      (id uuid primary key, tenant_id uuid, scope jsonb, placed_by text,  -- (cp)
                         placed_at timestamptz, released_at timestamptz);
create table findings   (id uuid primary key, tenant_id uuid, question text, body jsonb,
                         as_of timestamptz, corrects uuid references findings(id));
```

Two rules:

- **Edges and aliases are append-only.** A correction is a new row whose `supersedes` points at the old one. "Superseded by" is derived.
- **One as-of filter, written once.** Every chain and question query uses it:

```sql
select e.* from edges e
where e.asserted_at <= :t
  and not exists (select 1 from edges s
                  where s.supersedes = e.id and s.asserted_at <= :t);
```

## 6. Milestones

### M0. Freeze the contracts

1. Write the core contract, the OTLP mapping and the correlation convention as short specs.
2. Define the registry file format. Add platform classes: `audit.query`, `audit.export`, `audit.reidentify`, `audit.staff_access`, `audit.refusal`, `audit.drop`, `audit.tombstone`, `audit.hold`, `emitter.heartbeat`, `resolution.override`.
3. Implement canonical JSON hashing with cross-language test vectors.
4. Build `audit-lint` and `audit-gen`.
5. Decide CloudEvents attribute names and the OCSF mapping field in the class file.

**Done when:** an event with no registered class cannot be built with a generated SDK and fails `audit-lint` in CI.

### M1. Spine: ingest, evidence log, sealer, verifier

1. `auditd ingest`: OTLP over HTTP, emitter authentication, class validation against a cached registry, segment write with a create-only condition, acknowledge after the write.
2. Refusals: reject with the standard partial-success response and write an `audit.refusal` record.
3. `auditd sealer`: ordering, dedupe, hash tree, chained root, signed checkpoint, copy to the customer's anchor location.
4. `audit-verify`: recompute roots from segments and check signatures.
5. Object lock on the bucket in production; a local directory by default *(amended)*. `auditd` refuses an S3 bucket without object lock.

**Done when:** altering one byte of a segment makes `audit-verify` fail and name the segment, and stopping the database does not stop ingest.

### M2. Collector distribution and SDKs

1. Run the spike in section 2.
2. Build the distribution: OTLP receiver, file-log receiver for the stdout convention, file-backed queue, and your validate, redact and export components.
3. Emitter enrolment and batch signing in the export component.
4. Python and TypeScript SDKs: sequence per instance and class, correlation from trace context and baggage, fail-closed wait, fail-open drop count, heartbeat.
5. Package as a node agent and as a sidecar.

**Done when:** a fail-closed emit returns only after the event survives `kill -9` of the collector, and raises when the collector is stopped.

### M3. Completeness and the fault suite

1. Sequence reconstruction in the sealer; holes after a grace period become findings.
2. `audit.drop` records; heartbeat handling. *(Amended at stage 3: the records come from the SDK, not the collector. Only the emitter knows every sequence number it issued, and it is the only party still there when the collector is down. It reports each number it could not hand off, fail-open or fail-closed, once the collector takes events again.)*
3. Fault suite under load: kill the SDK process, collector, ingest, sealer and database; cut the network; fill the spool; fail object storage.

**Done when:** for every run, events emitted equal events sealed plus events named in refusal and drop records, for all fail-closed classes with no exceptions. The suite runs on every change from here on.

### M4. Hot index and audited reads

1. `auditd worker`: cursor over sealed segments into `events_idx`. `rebuild` command.
2. `auditd api`: point lookups by principal, resource, class and time.
3. Read grants: scoped, time-boxed, self-expiring.
4. Every query emits `audit.query` as a fail-closed class before results are returned. *(Amended at stage 4: the API writes the record straight to the evidence log and waits for the write, with no SDK or collector in between. The promise is the same, an unrecorded read is not served, and the API then depends only on the store it already reads proofs from.)*
5. Staff access path with `audit.staff_access` events written to the tenant's log.
6. Export of events and proofs.

**Done when:** a query with an expired grant is refused, every served query appears in the tenant's own log, and dropping `events_idx` and rebuilding returns identical results.

*Any service can adopt the product from here.*

### M5. Agent pack: first chain

1. Agent classes: `agent.identity.registered`, `agent.identity.rotated`, `agent.identity.retired`, `agent.run.start`, `agent.run.end`, `agent.tool.call`, `agent.tool.result`, `policy.decision`, `approval.granted`.
2. Instrument the agent runtime and the tool gateway with the SDK. Carry the chain id into each integration call.
3. Linker `propagated-id`. Edge table and the as-of filter.
4. Chain query: `GET /v1/chains?event=<id>&as_of=<time>`.
5. Incident question.

**Done when:** rebuilding edges from the evidence log returns a byte-identical chain. Keep this as a permanent test.

### M6. Identity and pull connectors

1. Connector framework; first connector for the identity provider's audit log, class `iam.grant` and `iam.revoke`, source class attested.
2. Agent registry feed.
3. Entities and time-scoped aliases; resolvers; operator override endpoint that writes `resolution.override`.
4. Linker `credential`: run to grant by token or session id.
5. Questions: orphans and access review.

*(Amended at stage 6, for what was built.)*

- *The connector interface is `Pull(config, position)`, not `Run(ctx, cursor, emit)`.* A connector returns the records after a position and the position to resume from. The runner turns records into events, stores them, and only then saves the position. An event's id and sequence number are derived from the record's own id in the source, so a crash between storing and saving re-reads the same records as the same events, and sealing sets the second copy aside. A record a connector cannot map stops the pull at that record; it is never skipped in silence.
- *Two more identity classes.* `iam.identifier.assigned` and `iam.subject.deactivated` join `iam.grant` and `iam.revoke`. Without them nothing records that an address changed hands or that a person left, which is what the milestone and the orphan findings rest on.
- *The first identity provider connector is generic.* It reads a paged JSON audit log over HTTP. Which real provider comes first is still an open decision; the lab runs it against a mock.
- *An agent's owner is resolved as of the registration.* The registry names the owner in its own words. That name is kept as written and resolved as of the moment the registry recorded it, so an address that later passes to somebody else does not hand them the agent. Whether that owner is still active is asked of the moment in question.
- *With no directory, an owner is unverified, not unknown.* If no identity provider's records are known for a tenant, a named owner cannot be checked. The orphans question says so and raises no finding for it. An agent with no owner named is an orphan either way.
- *An override takes effect when its event is indexed.* The endpoint writes `resolution.override` to the evidence log and nothing else. The alias appears when that event has been sealed and indexed, like any other, so a rebuild from the evidence gives the same aliases. The endpoint needs an operator grant, a third kind of read grant.
- *Aliases are append-only.* Ending a binding adds a row that supersedes the open one. The as-of filter for aliases is the same as for edges.

**Done when:** reassigning an email alias to a new person leaves last year's chain naming the original owner.

### M7. Coverage and time

1. Coverage manifest and `GET /v1/coverage`.
2. Watermarks and a measured completeness horizon per source.
3. Silence monitor against expected volume.
4. Gap nodes in the chain query, with reasons. Provisional marking.
5. Attestation question: signed evidence pack with as-of time, watermarks, coverage and gaps.

*(Amended at stage 7, for what was built.)*

- *The manifest is stored whole, one row per version.* A change writes the next version; a report cites the version in force at its as-of time. Adding a connector lists it in the manifest with what its kind emits and cannot see. A system the manifest does not list is a hole with reason `not_enabled`, marked as not declared.
- *How a source is known to be heard from.* A connector that reads a source to the end of its log writes `source.checked`, at most once per check interval. A reachable source with nothing new is then idle, and one that cannot be reached goes silent. For a pushed source the last event or heartbeat counts.
- *The horizon is declared and measured.* It is the larger of the declared value (or the default) and the 95th percentile of the delay between an event happening and arriving, over the source's last 200 events. Records more than a day old on arrival are a backfill and are left out.
- *When an answer is provisional.* For a pulled source: when its last successful check, less its horizon, is before the moment the answer is about. For a pushed source, which cannot be asked: until its horizon has passed. A chain is about its latest event; a pack is about the end of its period. A period that has not ended is never final.
- *Two kinds of quiet.* A `silent_source` finding has reason `not_heard_from` (nothing at all, for the silence window) or `below_expected_volume` (heard from, but under a tenth of its hourly volume, which is declared in the manifest or else its own average over the day before). A source marked intermittent, such as a batch job, raises neither.
- *A pack is signed by the API with the tenant's key and stored beside the tenant's segments.* Its id is the hash of its content, so the same question as of the same time is the same pack. `audit-verify --pack` checks the signature and that the checkpoint the pack cites is the one in the anchor.
- *No `watermarks` table.* How far a source has been heard from is read from the index as of the time asked, so it is rebuilt with the index and has an as-of answer.

**Done when:** stopping a connector for an hour raises a silence finding, and a pack produced in that hour is marked provisional.

### M8. Effects and inferred edges

1. Outbox receiver for the collector; class `record.effect`.
2. First vendor connector for a system of record.
3. Linkers `native-reference`, `fingerprint`, `actor-time` with confidence computed from competing candidates.
4. Calibration job: score inferred linkers against cases later proven by an exact edge.
5. Supersession with correction findings.

*(Amended at stage 8, for what was built.)*

- *One linker climbs the ladder.* The effects linker tries the request id first, then a fingerprint, then actor and time, and writes the edge under the method that matched. The request id may be on another record of the same change, which is how a late vendor record settles an earlier guess.
- *Confidence is a starting figure divided by the candidates.* Fingerprint starts at 0.95 and actor-and-time at 0.8; each is divided by the number of tool calls it could equally be. Actor-and-time looks back five minutes. These figures are a first setting, to be retuned from the calibration report.
- *A tool call carries an optional `fingerprint`.* Its arguments are sensitive and encrypted at the collector, so their hash cannot be compared by the service. The fingerprint is a separate, non-sensitive field.
- *Linking is the same in order and all at once.* A linker considers only events sealed no later than the one it is linking, so a rebuild gives the same edges, supersessions included.
- *A correction is raised only when something was reported on the old edge:* a read was answered with it, or a finding was raised about it. It cites those. An edge replaced before anyone saw it is still superseded and kept, with no correction, because there is nobody to correct.
- *Append-only is enforced by the database.* A trigger on `edges` and `aliases` refuses an update or a delete. A rebuild is the one exception: it names the tenant in `view_rebuilds` inside the transaction that empties the tenant's views.
- *The outbox table keeps its rows.* A relayed row is marked sent, not deleted. Its sequence number is assigned inside the service's transaction, so a rollback leaves no hole. The receiver reads SQLite or PostgreSQL.
- *The first vendor connector is generic,* like the identity provider's: a paged JSON log of changes. The lab runs it against a mock.

**Done when:** a late vendor record that contradicts an inferred edge produces a superseding edge, a correction finding, and an unchanged answer for the earlier as-of time.

### M9. Retention, analytics, export

1. Retention evaluated at delete time; signed tombstones; legal holds.
2. Sampling of execution classes at the collector by the class's published rule; sampling rate carried into every derived figure.
3. Parquet projection and ClickHouse.
4. Questions: drift, denials, standing versus just-in-time. Attributable coverage.
5. SIEM export in OCSF.
6. Re-identification grant with two-person approval for the most sensitive fields.
7. Chain and coverage pages.

*(Amended at stage 9, for what was built.)*

- *A tombstone is a signed document as well as an event.* The retention job stores a tombstone signed with the tenant's key beside the segments, records `audit.tombstone`, and only then removes the segment. The verifier accepts a missing segment only with a valid tombstone naming the same content. Rules exist for the execution, payload and derived classes; the control class cannot be given one.
- *`source.checked` is execution class, so retention removes it.* Coverage for a time older than the execution rule keeps then no longer shows when a source was last heard from. The execution rule should be at least as long as the period coverage and packs are asked about.
- *Sampling is a function of the event id.* The collector keeps an event of a sampled class when a hash of its id falls under the class's rate, so every collector decides alike. Sampled-out events are not reported as loss. The rate is read from the registry when a figure is made; events are not stamped with it. One lab class, `sample.metric`, is sampled.
- *ClickHouse was not run.* The projection writes Parquet files, and `auditd project` checks them against the index on six fixed queries. The ClickHouse table definition is in `deploy/clickhouse/`; loading it is untested, because the build machine has no ClickHouse.
- *The OCSF validator is bundled and partial.* `audit-verify --ocsf` checks the attributes OCSF 1.3 requires of the base event and of the three mapped classes. It is not the full OCSF schema.
- *Two-person fields are set per tenant,* with `auditd two-person`, not in the registry. The second person approves a pending request with their own re-identification grant; the approval is for the person who asked.
- *The pages take the grant as a `token` parameter* as well as a bearer header, because a browser cannot send one. The token is removed from the request before the read is recorded.
- *The denial and drift thresholds are fixed:* ten denials in the window and three times the window before; a tool first used in the window by an agent that had acted before it.

**Done when:** a delete under hold is refused, a delete without hold leaves a tombstone that `audit-verify` accepts, and every figure from sampled data shows its rate.

## 7. Tests that must exist

| Test | Guards |
| --- | --- |
| Unclassified event refused in CI and at ingest | §01 |
| Fault suite: emitted equals sealed plus refused plus dropped | §02 |
| Fail-closed emit survives collector `kill -9` | §02 |
| Rebuild gives identical chains | §03 |
| Altered segment detected by the verifier | §04 |
| Alias reassignment keeps history | §05 |
| Late event changes today's chain, not yesterday's | §06 |
| Quiet source raises a finding | §07 |
| Delete under hold refused; delete leaves a tombstone | §08 |
| Every served query appears in the tenant log | §09 |
| Each question has a consequence configured | §10 |
| Ingest stays up with the database down | Write-path independence |

## 8. Left out, with triggers

| Left out | Add when |
| --- | --- |
| Message broker | Consumers need sub-second fan-out. As a notifier only, never the store of record |
| Graph database | Chains routinely exceed what recursive SQL handles |
| Columnar engine before M9 | An analytics question is needed earlier |
| Out-of-process packs | Customers write their own linkers |
| Free-form search | The pack questions exist and customers still ask |
| Second cell | A customer needs another region |

## 9. Decisions needed before M2

- Whose bucket holds the evidence, and where checkpoints are anchored.
- Which classes are fail-closed by default.
- Collector placement for the first customers: node agent or sidecar.
- Whether you own the agent runtime and tool gateway.
- Which identity provider and which system of record get the first connectors.
- Final attribute and header names in the correlation convention.
