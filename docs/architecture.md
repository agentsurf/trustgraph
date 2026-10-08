# Architecture of the audit service, as built

This document describes the service as the code implements it. It was written by reading the code, not the design documents. Where it names a function, the file path is given so you can open it.

- **Sections 1 to 4** give the shape: what runs, where data lives, how the code is layered.
- **Sections 5 to 12** take one flow each, with a diagram.
- **Section 13** walks through the code for seven concrete tasks.
- **Section 14** lists what holds the guarantees in place, and section 15 what is limited.

The diagrams are Mermaid. GitHub and most Markdown viewers draw them; in a plain text editor they read as indented lists of arrows.

## 1. The system in one picture

Services emit audit events through an SDK to a collector on the same machine. The collector forwards them to the audit service, which writes them to an evidence log, seals the log with signed checkpoints, and builds views for reading.

```mermaid
flowchart LR
  subgraph customer["Customer machine"]
    svc["Service + SDK"]
    files["JSON lines file"]
    outbox[("Service DB: audit_outbox")]
    col["auditcol (collector)"]
    svc -- "OTLP/HTTP, localhost" --> col
    files -- "tailed" --> col
    outbox -- "polled" --> col
  end
  subgraph service["Audit service (auditd)"]
    ingest["ingest"]
    sealer["sealer"]
    worker["worker"]
    conn["connector"]
    api["api"]
  end
  third["Third-party audit logs"]
  ev[("Evidence store")]
  anchor[("Anchor store")]
  db[("Database")]
  reader["Reader / auditor"]
  verify["audit-verify"]

  col -- "signed OTLP batches" --> ingest
  third -- "HTTP pull" --> conn
  ingest -- "segments" --> ev
  conn -- "segments" --> ev
  sealer -- "checkpoints" --> ev
  sealer -- "checkpoint copies" --> anchor
  sealer --> db
  worker -- "reads checkpoints + segments" --> ev
  worker --> db
  api --> db
  api -- "own records, proofs, packs" --> ev
  reader -- "grant token" --> api
  verify -- "reads only" --> ev
  verify -- "reads only" --> anchor
```

**The one rule everything follows.** The evidence store is the only source of truth. The database holds control data (tenants, credentials, grants, rules) and views (index, edges, aliases). Every view can be deleted and rebuilt from the evidence store.

## 2. What runs

### 2.1 Programs

| Program | Source | What it is |
| --- | --- | --- |
| `auditd` | `cmd/auditd/main.go` | The service. One binary; the first argument picks a role or an admin command |
| `auditcol` | `collector/`, assembled by `collector/builder.yaml` | An OpenTelemetry Collector distribution with four audit components |
| `audit-verify` | `cmd/audit-verify/main.go` | Checks the log, an export, a pack or an OCSF file. Needs only files and a public key |
| `audit-lint` | `cmd/audit-lint/main.go` | Checks the class registry and the canonical-JSON test vectors |
| `audit-gen` | `cmd/audit-gen/main.go` | Generates the SDKs' class constructors from the registry |
| `audit-sample` | `cmd/audit-sample/` | Sample emitter, demo agent, load generator, mock third parties, demo outbox service |

### 2.2 Roles of `auditd`

`serve` in `cmd/auditd/main.go` starts one goroutine group per role. `auditd all` starts all five in one process.

| Role | Package | Loop | Reads | Writes |
| --- | --- | --- | --- | --- |
| `ingest` | `internal/ingest` | HTTP server on `--listen` | Credential cache | Segments |
| `sealer` | `internal/seal` | Every `--seal-interval` | Segments | Checkpoints, anchor copies, sealing tables, completeness tables, findings |
| `worker` | `internal/view` | Every `--index-interval` | Checkpoints, segments | Index, keys, aliases, edges, findings |
| `connector` | `internal/connect` | Every `--pull-interval` | Third-party logs over HTTP | Segments, connector cursors |
| `api` | `internal/api` | HTTP server on `--api-listen` | Database views, evidence | Its own audit events, packs |

Each role depends on as little as it can:

- **Ingest needs only the evidence store.** It holds emitter credentials in memory, refreshed from the database every `--credential-refresh`, with a snapshot on disk (`internal/ingest/auth.go`). It keeps accepting events, and can restart, while the database is down.
- **The sealer is the only writer of a tenant's chain.** On PostgreSQL `TenantTx` takes an advisory lock per tenant (`internal/db/db.go`), so two sealers cannot seal the same tenant at once.
- **The worker reads only sealed data.** It never sees an event that is not in a signed checkpoint.

### 2.3 The collector's pipeline

`collector/config/node-agent.yaml` wires two pipelines. Both end in the same exporter and the same on-disk queue.

```mermaid
flowchart LR
  otlp["otlp receiver<br/>(SDKs)"] --> v1["auditvalidate<br/>on_invalid: reject"]
  fl["file_log receiver<br/>(JSON lines)"] --> v2["auditvalidate/lines<br/>on_invalid: drop"]
  ob["auditoutbox receiver<br/>(outbox table)"] --> v2
  v1 --> r["auditredact"]
  v2 --> r
  r --> q[("persistent queue<br/>file_storage, fsync")]
  q --> x["auditexport<br/>sign + send"]
  x --> ing["ingest"]
```

| Component | Source | Does |
| --- | --- | --- |
| `auditvalidate` | `collector/processor/auditvalidate` | Validates each event against the registry. Applies the class's sampling rule (`sampledOut`). Rejects back to the caller, or drops and logs for lines |
| `auditredact` | `collector/processor/auditredact` | Encrypts each sensitive field to the tenant's re-identification public key |
| `auditexport` | `collector/exporter/auditexport` | Signs each event with the collector's Ed25519 key, posts the batch, retries without limit |
| `auditoutbox` | `collector/receiver/auditoutbox` | Polls a service's outbox table and marks a row sent only after the pipeline took it |

Three settings carry the fail-closed promise and must not be changed: no `batch` processor, `fsync: true` on `file_storage`, and `block_on_overflow: false` on the queue.

## 3. Where data lives

### 3.1 Object stores

`internal/objstore` defines `Store` with create-only `Put`, `Get`, `List`, `Children`. Two implementations: a local directory (`dir.go`, files made read-only) and S3 (`s3.go`). `Delete` is a separate optional interface, used only by retention.

| Key | Store | Written by | Content |
| --- | --- | --- | --- |
| `t/<tenant>/seg/<retention class>/yyyy/mm/dd/hh/<uuidv7>.jsonl.zst` | Evidence | Ingest, connector, API, retention | A segment: one canonical-JSON event per line, zstd-compressed |
| `t/<tenant>/ckpt/<20-digit seq>.json` | Evidence and anchor | Sealer | A signed checkpoint |
| `t/<tenant>/keys/<key id>` | Anchor | `tenant create` | The tenant's public key |
| `t/<tenant>/pack/<pack id>.json` | Evidence | API | A signed evidence pack |
| `t/<tenant>/tomb/<segment path>.json` | Evidence | Retention | A signed tombstone for a removed segment |

Key builders are in `internal/segment/key.go`.

### 3.2 Database

SQLite by default, PostgreSQL by configuration (`internal/db/db.go`). One set of migrations in `migrations/` runs on both, so identifiers, hashes and timestamps are text. Queries use `?` placeholders, rewritten to `$n` for PostgreSQL by `Rebind`.

| Group | Tables | Rebuildable from evidence |
| --- | --- | --- |
| Control plane | `tenants`, `emitters`, `read_grants`, `connectors`, `connector_cursors`, `coverage_manifests`, `retention_rules`, `legal_holds`, `two_person_fields`, `reidentify_requests` | No. This is configuration |
| Sealing | `segments`, `checkpoints`, `sealed_events`, `duplicates` | Yes, by the sealer's `recover` |
| Completeness | `seq_ranges`, `seq_explained`, `emitter_instances`, `seq_holes` | Yes, replayed in sealed order |
| Views | `events_idx`, `event_principals`, `event_keys`, `edges`, `entities`, `aliases`, `cursors` | Yes, by `auditd rebuild` |
| Findings | `findings` | No. A finding is raised once and resolved, not recomputed |
| Guard | `view_rebuilds` | Transient marker used during a rebuild |

**Tenant isolation.** Every tenant table carries `tenant_id` and every query filters on it. On PostgreSQL, `rowLevelSecurity` also puts a policy on each table in `migrations.TenantTables`, keyed on a session setting that `TenantTx` sets. `ControlTx` sets no tenant, so it sees no tenant rows at all.

**Append-only claims.** `appendOnly` in `internal/db/db.go` installs triggers that refuse `UPDATE` and `DELETE` on `edges` and `aliases`. A delete is allowed only while the tenant is named in `view_rebuilds`, which `Rebuild` does inside its own transaction.

### 3.3 Keys

| Key | Kind | Held by | Used for |
| --- | --- | --- | --- |
| Tenant signing key | Ed25519 | `seal.FileSigner`, files in the keys directory | Checkpoints, packs, tombstones |
| Collector signing key | Ed25519 | The collector's machine; public half enrolled on the emitter | Per-event emitter signature |
| Tenant re-identification key | X25519 | Private half in the keys directory; public half given to collectors | Sealed-box encryption of sensitive fields |
| Emitter token, grant token | Random 32 bytes | Shown once; the database stores a hash | Bearer credentials |

## 4. How the code is layered

Dependencies point downward. Nothing in a lower row imports a higher one.

```mermaid
flowchart TB
  cmd["cmd/*, collector/*"]
  roles["ingest, seal, view, connect, api, retention"]
  domain["chain, coverage, identity, completeness, columnar, evidencepack, ocsf, verify"]
  packs["pack/agent, pack/iam, pack/platform, pack/feed"]
  packif["pack (interfaces)"]
  base["contract, registry, segment, objstore, db, redact, access, control"]
  sdk["sdk/go/audit (generated constructors + emitter)"]
  cmd --> roles --> domain --> packs --> packif --> base
  roles --> sdk
  packs --> base
```

| Package | Responsibility |
| --- | --- |
| `internal/contract` | The event contract: field names (`names.go`), canonical JSON (`canonical.go`), validation (`event.go`), OTLP mapping (`otlp.go`), emitter signatures (`sign.go`), UUIDv7 and time formats (`uuid.go`) |
| `internal/registry` | Loads and lints class definitions from `registry/**/*.yaml` |
| `internal/gen` | Generates Go, Python and TypeScript constructors from the registry |
| `internal/segment` | Segment codec, key layout, RFC 6962-style hash tree, chain root, inclusion proofs |
| `internal/pack` | Interfaces a domain pack implements: `Keys`, `Reaches`, `Linkers`, `Resolvers`, `Connectors`, `Questions` |
| `internal/pack/*` | The three packs compiled in: `agent`, `iam`, `platform` |
| `internal/testkit` | Shared test fixtures: an environment with stores and keys, a clock, a fake third-party feed |

**Packs are the extension point.** `pack.MustRegister` is called once in `cmd/auditd/main.go`. The worker, the chain query and the API then iterate `pack.All()`; none of them names a pack.

## 5. The event and its class

### 5.1 Shape of an event

An event is a flat JSON object. `internal/contract/names.go` freezes the names.

| Set by | Fields |
| --- | --- |
| The emitter | `id` (UUIDv7), `class`, `class_version`, `tenant`, `source_id`, `emitter_instance`, `emitter_seq`, `event_time`, `principal`, `action`, `outcome`, `resource`, `authority`, `correlation`, `extension`, `payload_ref`, `payload_hash`, `redactions` |
| The collector | `emitter_signature`, and encrypted envelopes in place of sensitive values |
| Ingest | `source_class`, `retention_class`, `fail_closed`, `receipt_time` |
| The index, on read | `ingest_seq`, `segment`, `leaf_hash` |

- `principal` is an ordered list of `{kind, id, system}`, from who started the work to who acted.
- `source_class` is `observed` for events that came through ingest and `attested` for events a connector pulled. Gap nodes in a chain carry `absent`.
- `emitter_seq` counts per emitter instance and class. It is what makes loss measurable (section 8).

### 5.2 Canonical JSON

`contract.Canonicalize` produces RFC 8785 canonical JSON. Every stored line is canonical, so the same event is always the same bytes. Hashes, signatures and pack ids all rest on this. `ParseJSON` is strict: duplicate keys and invalid UTF-8 are errors.

### 5.3 Classes

A class is one YAML file. `internal/registry/registry.go` enforces the rules.

```yaml
class: order.placed
version: 1
retention_class: control      # control | execution | payload | derived
fail_closed: true
sampling: none                # or {rate, rule, rule_version}; never on a control class
ocsf: null                    # or an OCSF class name
extension:
  order_id: {type: string, required: true}
sensitive: [customer_email]
```

The registry is embedded in `auditd` and `auditcol` (`registry/embed.go`), so both agree on what a class is. `audit-gen` writes one constructor per class into each SDK. There is no SDK call that takes a class name, so an unclassified event cannot be built by accident. Ingest refuses one that is sent anyway.

## 6. Write path: from a service to the evidence log

```mermaid
sequenceDiagram
  participant S as Service
  participant K as SDK emitter
  participant C as Collector
  participant I as Ingest
  participant E as Evidence store

  S->>K: OrderPlaced(params)
  K->>K: stamp id, emitter_seq, event_time, correlation
  K->>C: POST /v1/logs (OTLP JSON)
  C->>C: validate against registry, apply sampling
  C->>C: encrypt sensitive fields
  C->>C: append to on-disk queue, fsync
  C-->>K: 200
  K-->>S: nil (fail-closed call returns)
  Note over S: only now does the service act
  C->>C: sign each event (Ed25519)
  C->>I: POST /v1/logs (protobuf, bearer token)
  I->>I: authenticate, validate, check redaction, verify signature
  I->>I: stamp source_class, retention_class, fail_closed, receipt_time
  I->>E: Put one segment per retention class
  E-->>I: stored
  I-->>C: 200 (+ partial success for refusals)
  C->>C: remove batch from queue
```

**What each hop guarantees**

| Hop | Guarantee | Where |
| --- | --- | --- |
| SDK to collector | A fail-closed emit returns only after the collector's 200. Any error wraps `ErrNotRecorded` | `Emitter.Emit` in `sdk/go/audit/emitter.go` |
| Collector accept | 200 means the event is in the fsynced queue. A full queue answers at once with an error | `file_storage` + `sending_queue` in the collector config |
| Collector to ingest | A batch leaves the queue only on 200. 400, 413, 415 are permanent; everything else is retried forever | `sender.push` in `collector/exporter/auditexport/auditexport.go` |
| Ingest to store | 200 is sent only after every segment `Put` has returned. A store failure answers 503 and nothing is acknowledged | `Server.accept`, `writeSegments` in `internal/ingest/ingest.go` |

**What ingest does with a bad event.** `accept` validates each record in turn.

| Problem | Result |
| --- | --- |
| Unknown class or version, invalid core or extension, sensitive field not encrypted, wrong tenant, signature does not match the event | The event is refused. An `audit.refusal` event is written in its place, naming the refused instance, class and sequence number |
| Signed by a key other than the enrolled one (`ErrWrongSigner`) | The whole batch gets 403. Nothing is stored. The collector keeps it |
| Evidence store unavailable | 503. Nothing is stored. The collector keeps it |

A refusal record is built with the generated `AuditRefusal` constructor, so ingest itself cannot write an unclassified event.

**The service's own events** (reads, overrides, tombstones, connector checks) skip the collector. `ingest.Local.Record` in `internal/ingest/local.go` stamps and writes them straight to the evidence store and returns only once they are stored.

## 7. Sealing: making the log tamper-evident

The sealer turns loose segments into a hash chain with a signed head.

```mermaid
flowchart TB
  subgraph seg1["Segment A"]
    l1["line 1"] --> h1["leaf hash"]
    l2["line 2"] --> h2["leaf hash"]
    h1 --> ta["tree root A"]
    h2 --> ta
  end
  subgraph seg2["Segment B"]
    l3["line 1"] --> h3["leaf hash"] --> tb["tree root B"]
  end
  prev["chain root of checkpoint n-1"] --> c1["H(0x02, prev, root A, key A)"]
  ta --> c1
  c1 --> c2["H(0x02, c1, root B, key B)"]
  tb --> c2
  c2 --> cp["checkpoint n: chain_root, segment list, signature"]
```

- A leaf is `H(0x00, line)`, an interior node `H(0x01, left, right)`, a chain link `H(0x02, previous, tree_root, segment_key)`. The leading byte keeps the three apart (`internal/segment/hash.go`).
- A checkpoint lists its segments with line count, tree root, first and last ingest sequence, and which lines are duplicates. Its body is canonical JSON, signed with the tenant's key (`internal/seal/checkpoint.go`).

**One sealing pass**, `Sealer.SealTenant` in `internal/seal/sealer.go`, inside one tenant transaction:

```mermaid
flowchart TB
  a["recover: take in checkpoints that are in evidence but not in the database"] --> b["anchorPending: copy checkpoints not yet in the anchor"]
  b --> c["readHead: last checkpoint seq, chain root, last ingest seq"]
  c --> d["unsealed: list segments older than the settle window that are not in the segments table"]
  d --> e{"any?"}
  e -- no --> z["completeness.Evaluate"]
  e -- yes --> f["sealSegment for each, in UUIDv7 order"]
  f --> g["compute chain root, sign"]
  g --> h["Put checkpoint in evidence (first)"]
  h --> i["insert checkpoint and segment rows"]
  i --> z
  z --> j["commit, then copy to anchor"]
```

Points that matter:

- **Settle window.** A segment is sealed only once it is older than `--settle`, so segments written close together are sealed in the order they were written.
- **Evidence first.** The checkpoint is written to the evidence store before the database row. If the process dies in between, `recover` reads the checkpoint back on the next pass and replays it with its recorded duplicate list.
- **Duplicates.** `sealSegment` inserts each event id into `sealed_events`. An id already there marks the line as a duplicate in the checkpoint. The line stays in the immutable segment; views skip it. This is what absorbs every retry in the system.
- **Ingest sequence.** Each line gets a tenant-wide `ingest_seq`, assigned here. Views are ordered by it.
- **An unreadable segment** is skipped and logged. It does not stall the chain. The verifier reports it.
- **Listing.** A pass lists only the last `--lookback` hours; every 300th pass lists everything.

## 8. Completeness: measuring loss

Every event carries `emitter_seq`. The sealer feeds each non-duplicate event to `completeness.Track`, which merges the number into `seq_ranges` for its instance and class.

Three kinds of event explain a missing number:

| Event | Written by | Explains |
| --- | --- | --- |
| `audit.refusal` | Ingest | One number: the event was received and refused |
| `audit.drop` | The SDK emitter | A run of numbers it issued and could not hand off, with a reason |
| `emitter.heartbeat` | The SDK emitter | The last number issued per class, so loss at the tail is visible too |

`completeness.Evaluate` runs at the end of every sealing pass:

```mermaid
flowchart LR
  r["seq_ranges per instance + class"] --> g["gaps between ranges, and up to the heartbeat's last_seq"]
  g --> s["subtract seq_explained"]
  s --> h["holes"]
  h --> t{"older than grace?"}
  t -- "yes, class not sampled" --> f["loss finding"]
  t -- no --> w["wait"]
  hb["last heartbeat"] --> q{"running and older than silent-after?"}
  q -- yes --> sf["silent_emitter finding"]
```

The emitter side is in `sdk/go/audit/emitter.go`. `notHandedOff` remembers each number that was issued and not sent. `flushDrops` turns the runs into `audit.drop` records and retries each with the same id until it is delivered. `Close` keeps trying until its deadline.

## 9. Views: index, identity and edges

The worker loop is `Indexer.Run` in `internal/view/index.go`. Each tick does two things per tenant.

```mermaid
flowchart TB
  subgraph sgIndex["Indexer.IndexTenant (cursor: events_idx)"]
    c1["read checkpoint cursor+1 from evidence"] --> c2["for each segment in it: decode, skip duplicate lines"]
    c2 --> c3["insert events_idx, event_principals"]
    c3 --> c4["insert event_keys from every pack's Keys()"]
    c4 --> c5["advance cursor, same transaction"]
  end
  subgraph sgLink["Linker.LinkTenant (cursor: edges)"]
    d1["next batch of events by ingest_seq"] --> d2["every pack's Resolvers -> identity.Store -> aliases"]
    d2 --> d3["every pack's Linkers -> edges"]
    d3 --> d4["superseding edge? -> correct() may raise a correction"]
    d4 --> d5["advance cursor"]
  end
  subgraph sgWatch["Linker.Watch"]
    e1["identity.Evaluate: orphan_agent findings"]
    e2["coverage.Watch: silent_source findings"]
  end
  sgIndex --> sgLink --> sgWatch
```

### 9.1 Index

One row per sealed, non-duplicate event in `events_idx`, with the full canonical line in `body`, its segment key, line number, leaf hash and checkpoint. `event_keys` holds the identifiers an event shares with others, as each pack declares them. For example the agent pack gives a tool call the keys `run_id`, `call_id`, `agent_id`, `signature`, `actor_system` and, if set, `fingerprint`.

### 9.2 Identity

`internal/identity` binds identifiers to entities for a period.

- An entity id is a hash of the tenant, the identity space and the stable identifier (`EntityID`).
- An alias row has `valid_from`, `valid_to`, `asserted_at`, `supersedes`. Rows are never edited. Ending or reassigning a binding adds a row that supersedes the open one (`Store`, `closeAlias` in `store.go`).
- `Resolve(system, id, at, asOf)` returns the binding that held at `at`, among the rows asserted by `asOf` and not superseded by then.
- An agent's owner is kept as the registry named it and resolved as of the registration (`OwnerOf`), so a reassigned address does not hand the agent to its new holder.

### 9.3 Edges

An edge is a claim: `from`, `to`, `type`, `method`, `confidence`, `evidence`, `asserted_at`, `supersedes`.

| Linker | Pack | Method | Joins |
| --- | --- | --- | --- |
| `PropagatedID` | agent | `propagated-id`, confidence 1 | Run to identity, approval, tool call, run end; tool call to decision and result. By an id both events carry |
| `Credential` | agent | `credential`, confidence 0.9 | Run to the grant its credential was issued under |
| `Effects` | agent | `native-reference` (1), `fingerprint` (0.95 / n), `actor-time` (0.8 / n) | A change in a system of record to the tool call that caused it. It picks the strongest that applies |
| `Revocation` | iam | `propagated-id` | A revoke to its grant |

Three properties make edges rebuildable and correctable:

- **Deterministic ids.** `EdgeID` hashes tenant, endpoints, type, method and linker version, plus a variant and the superseded id when set.
- **Deterministic time.** `asserted_at` is the latest receipt time among the events the claim rests on, never the wall clock.
- **Order independence.** `Effects` considers only events with an ingest sequence no later than the one being linked (`seen`), so linking as events arrive and linking everything in a rebuild give the same edges.

**Supersession.** When `Effects.relink` finds a stronger or different link than the one held, it returns an edge with `Supersedes` set. The old row stays. `correct` in `internal/view/correct.go` raises a `correction` finding only if the parent changed and something was reported on the old edge: a read whose query named either end, or an earlier finding. The finding's id is derived from the superseded edge, so it is stored once however often the views are rebuilt.

### 9.4 Rebuild

`Indexer.Rebuild` deletes a tenant's edges, aliases, entities, keys, principals, index rows and cursors, then replays every checkpoint and re-links. Findings and control data are untouched.

## 10. Read path

Every read goes through `Server.authorizeWith` in `internal/api/api.go`.

```mermaid
sequenceDiagram
  participant R as Reader
  participant A as API
  participant D as Database
  participant E as Evidence store

  R->>A: GET /v1/chains?event=X&as_of=T (Bearer grant)
  A->>D: access.Lookup(token hash)
  alt unknown grant
    A-->>R: 401 no_grant
  else expired, revoked, out of scope, wrong kind
    A->>E: record audit.query (denied)
    A-->>R: 403 with reason
  else allowed
    A->>E: record audit.query (allowed) and wait
    alt record could not be stored
      A-->>R: 503 not_recorded
    else stored
      A->>D: chain.Query(X, T)
      A-->>R: 200 answer
    end
  end
```

- **The record comes first.** If the `audit.query` event cannot be stored, the read is not served.
- **Grants** have a kind (`read`, `staff`, `operator`, `reidentify`), a scope (sources, classes, period) and an expiry of at most 90 days (`internal/access`). A staff grant also writes `audit.staff_access`. A scoped grant cannot ask for a chain, a question, coverage or a pack.
- **Endpoints**, all registered in `Server.Handler`:

| Endpoint | Returns |
| --- | --- |
| `GET /v1/events`, `/v1/events/{id}` | Point lookups by principal, resource, class, source, receipt time. A single event comes with its inclusion proof |
| `GET /v1/export` | JSON lines with a proof per event, or `format=ocsf` |
| `GET /v1/chains` | The chain an event belongs to, as of a time |
| `GET /v1/questions/{name}` | A pack's named question. A question of kind `pack` is signed and stored |
| `GET /v1/coverage`, `/v1/packs/{id}`, `/v1/resolution` | Coverage, a stored pack, who an identifier named |
| `POST /v1/resolution/overrides` | An operator's identity decision, written as an event |
| `POST /v1/reidentify`, `/v1/reidentify/{id}/approve` | Decrypt one sensitive field; second-person approval |
| `GET /ui/chain`, `/ui/coverage` | The same answers as HTML |

### 10.3 The console

`internal/ui` is a set of pages for people who do not use a terminal, served by the API role under `/console/`. `cmd/auditd/main.go` mounts it beside the API on the same listener.

- **Server-rendered.** Go templates and one stylesheet, embedded in the binary. No script, no build step. The pages send a content security policy that allows nothing but their own stylesheet and forms.
- **No new way to the data.** `Console.enter` runs on every page. It reads the access key from an HttpOnly, SameSite=Strict cookie, checks it, and then calls `api.Server.Authorize`, which is the same grant check and the same `audit.query` record an API read gets. If the record cannot be stored, the page shows nothing.
- **Sign-in is a grant.** A person pastes the access key they were given. Only a key for the whole tenant is accepted, because the pages follow work across services.
- **Plain words.** `plain.go` holds every sentence: `describe` for an event, `linkText` for an edge, `findingText` for a finding. Nothing else in the package words a record.
- **Traces.** `traceList` groups a source's events by chain id, or shows a lone event as its own row. `trace` renders `chain.Query` in the order things happened, with gap nodes as dashed steps.
- **The verified badge is a real check.** `api.Server.ExportEvents` builds a proof-carrying export of the trace's events and `verify.Export` checks it against the tenant's public key. It is the server checking itself; `audit-verify` remains the independent check.
- **Changes need an operator grant** and go through the functions the command line uses: `retention.SetRule`, `access.Create` (viewer keys only), `access.Revoke`, `connect.Add`. Forms are refused when sent from another site (`sameOrigin`).

| Page | Shows |
| --- | --- |
| `/console/` | Sources with their state, open findings as "Needs attention", traces of the selected source with search and filters. With no records yet, the first steps to take |
| `/console/trace?event=` | One trace, step by step |
| `/console/settings` | Sources, retention, who has access, alerts, sensitive fields |
| `/console/signin` | Paste an access key |

### 10.1 The chain query

`chain.Query` in `internal/chain/chain.go` is a breadth-first walk over edges, filtered as of a time.

- **As-of filter.** An edge counts if `asserted_at <= T` and no edge asserted by `T` supersedes it. A node counts if its `receipt_time <= T`. The same filter, on `aliases`, is used for identity.
- **Direction rule.** Authority edges (`authorised-by`, `acted-as`) are followed upward only once reached, so the walk goes up to an agent identity or a grant and does not come back down into every other run that relied on it.
- **Enrichment.** Each node gets `resolved_principal` from `identity.ResolvePrincipal`. Each system a node reaches into (from the packs' `Reaches`) that the coverage manifest does not cover becomes a gap node with a reason.
- **Summary fields.** `weakest_link` (the lowest-confidence edge), `watermarks` per source, `manifest_version`, and `provisional` with the sources still `behind`.

### 10.2 Coverage and provisional answers

`coverage.Report` in `internal/coverage/state.go` computes, per source and as of a time:

- When it was last heard from: the latest event, heartbeat or `source.checked` event.
- Its horizon: the larger of the declared value (or the default) and the 95th-percentile delay over its last 200 events.
- Complete-through: for a pulled source, last check minus horizon; for a pushed source, as-of minus horizon.

`Result.Behind(through)` lists the sources not yet complete through a moment. A chain is about its latest event; a pack about the end of its period.

## 11. Pull connectors

```mermaid
sequenceDiagram
  participant R as Runner
  participant D as Database
  participant C as Connector (pack)
  participant T as Third-party log
  participant E as Evidence store

  R->>D: load cursor (position, next seq per class)
  loop until no records, at most 20 rounds
    R->>C: Pull(config, position)
    C->>T: GET ?after=position&limit=200
    T-->>C: records, next
    C-->>R: []Record mapped to classes
    R->>R: event id = UUIDv7 derived from record time and source id
    R->>E: RecordAttested (source_class = attested)
    R->>D: save cursor
  end
  R->>E: source.checked (reached the end), at most once per check interval
```

- **Idempotent by construction.** `contract.DeterministicUUIDv7` derives the event id from the record's own id, and the sequence number comes from the cursor. A crash between storing and saving the cursor re-reads the same records as the same events, and sealing marks the second copies as duplicates.
- **No silent skipping.** A record a connector cannot map returns an error; the position does not move past it.
- **Three kinds** are compiled in: `idp-audit` (iam pack), `agent-registry` and `vendor-audit` (agent pack). All read through `pack/feed`.

## 12. Retention and re-identification

### 12.1 Retention

`retention.Job.Run` in `internal/retention/retention.go`:

```mermaid
flowchart TB
  a["for each rule (execution, payload, derived)"] --> b["segments of that class, not tombstoned, sealed longer ago than keep"]
  b --> c{"active hold covers sealed_at?"}
  c -- yes --> d["record audit.tombstone, outcome denied, authority = hold id"]
  c -- no --> e["1. Put signed tombstone document"]
  e --> f["2. record audit.tombstone, outcome succeeded"]
  f --> g["3. Delete segment"]
  g --> h["4. delete its rows from the index, mark segment tombstoned"]
```

The order means a crash leaves a tombstone and a segment, never a hole. The verifier (`checkSegment` in `internal/verify/verify.go`) accepts a missing segment only when `seal.CheckTombstone` finds a tombstone signed by the tenant that names the same tree root and line count. The control class cannot be given a rule.

### 12.2 Re-identification

A sensitive field is stored as an envelope `{enc, key_id, ct}`: a NaCl sealed box (`x25519-xsalsa20-poly1305`) to the tenant's X25519 key (`internal/redact`). `Server.reidentify` in `internal/api/reidentify.go` requires a grant of kind `reidentify`, checks `two_person_fields`, writes `audit.reidentify`, and only then returns the opened value. For a two-person field the first call creates a row in `reidentify_requests` and answers 202 until a different grantee approves it.

## 13. Code walkthroughs

Each walkthrough names the functions in the order they run.

### 13.1 A fail-closed event, end to end

Start: `em.OrderPlaced(ctx, params)` in a service.

| Step | File and function | What happens |
| --- | --- | --- |
| 1 | `sdk/go/audit/classes_gen.go` `OrderPlaced` | Checks each field against the class and returns a `Draft` that carries `failClosed` |
| 2 | `sdk/go/audit/class_methods_gen.go` `(*Emitter).OrderPlaced` | Calls `Emit` |
| 3 | `sdk/go/audit/emitter.go` `Emit` → `stamp` | Adds `id`, `tenant`, `source_id`, `emitter_instance`, the next `emitter_seq` for the class, `event_time`, and the correlation from `ctx` |
| 4 | `emitter.go` `post` → `otlpRequest` | Builds an OTLP JSON request and posts it to the collector. An error goes to `notHandedOff` and comes back wrapped in `ErrNotRecorded` |
| 5 | `collector/processor/auditvalidate` `process` | `convert.Events` maps OTLP to event maps; `contract.ValidateEmitted` checks them; `sampledOut` applies the class's rule |
| 6 | `collector/processor/auditredact` `process` | `redact.Event` replaces each sensitive value with an envelope and lists it in `redactions` |
| 7 | Collector queue | The batch is written to `file_storage`. The receiver answers 200. Step 4 returns nil |
| 8 | `collector/exporter/auditexport` `push` | `contract.Sign` adds `emitter_signature` over `SigningBytes`; the batch is posted as protobuf |
| 9 | `internal/ingest/ingest.go` `logs` | Authenticates the token through `Credentials.Lookup`, decodes the body |
| 10 | `ingest.go` `accept` | `contract.FromOTLP`, `ValidateEmitted`, `RequireRedacted`, tenant check, `VerifySignature`; then `stampLine` |
| 11 | `ingest.go` `writeSegments` | `segment.Encode`, `segment.Key`, `Store.Put`, one segment per retention class |
| 12 | `internal/seal/sealer.go` `SealTenant` | Next pass after the settle window: `sealSegment`, checkpoint signed and written |
| 13 | `internal/view/index.go` `IndexTenant` | The event becomes a row in `events_idx` with its keys |
| 14 | `internal/view/link.go` `LinkTenant` | Resolvers and linkers run over it |

### 13.2 Answering `GET /v1/chains`

| Step | File and function | What happens |
| --- | --- | --- |
| 1 | `internal/api/chains.go` `chains` | Rejects unknown parameters; `asOfParam` parses `as_of` or uses now |
| 2 | `internal/api/api.go` `authorizeWith` | `access.Lookup`, `Grant.Check`, scope check, then `Recorder.Record` of `audit.query` |
| 3 | `internal/ingest/local.go` `Local.Record` | Stamps the event and writes a segment. Step 2 waits for this |
| 4 | `internal/chain/chain.go` `Query` | Loads the start node if received by `T`; walks `asOfEdges` breadth-first with the upward-only rule |
| 5 | `chain.go`, node loop | `identity.ResolvePrincipal` and `identity.OwnerOf` per principal; `p.Reaches` per pack |
| 6 | `internal/coverage/state.go` `Report` | Manifest in force at `T`, per-source state; gap nodes from `Manifest.System` |
| 7 | `chain.go`, tail | Sorts nodes by ingest sequence and edges by endpoint order, computes `weakest_link`, `watermarks`, `provisional` |
| 8 | `api.go` `respond` | Writes canonical JSON |

### 13.3 Adding a class

| Step | Where | What happens |
| --- | --- | --- |
| 1 | `registry/<pack>/<name>.yaml` | The definition |
| 2 | `cmd/audit-lint` → `registry.Load` | Checks keys, types, retention class, sampling, that a control class is not sampled, that sensitive fields exist |
| 3 | `cmd/audit-gen` → `internal/gen` | `golang.go`, `python.go`, `typescript.go` each write a params type, a constructor and an emitter method |
| 4 | Rebuild | `registry/embed.go` embeds the YAML into `auditd` and `auditcol` |
| 5 | Optional: a pack | Add the class's shared identifiers to the pack's `Keys`, and a rule to a linker, if the class should join chains |

### 13.4 One connector pull

| Step | File and function | What happens |
| --- | --- | --- |
| 1 | `internal/connect/connect.go` `Runner.Pass` | `List` loads every configured connector |
| 2 | `connect.go` `Runner.Pull` | `Find(kind)` looks the connector up across packs; `loadCursor` |
| 3 | `internal/pack/iam/iam.go` `IDPAudit.Pull` | `feed.Pull` fetches a page; each record is mapped to a `pack.Record` |
| 4 | `connect.go` `Pull`, loop body | Builds events with `DeterministicUUIDv7`, instance `connector/<name>`, sequence from the cursor |
| 5 | `internal/ingest/local.go` `RecordAttested` | Validates, stamps `attested`, writes segments |
| 6 | `connect.go` `saveCursor` | Only after step 5 returned |
| 7 | `connect.go` `Runner.check` | If the pull reached the end, records `source.checked` |

### 13.5 An inferred edge being superseded

Setting: a `record.effect` with no request id was linked by actor and time. A second record of the same change arrives with a request id.

| Step | File and function | What happens |
| --- | --- | --- |
| 1 | `internal/view/link.go` `LinkTenant` | The new event reaches `Effects.Link` |
| 2 | `internal/pack/agent/effects.go` `Link` | Collects the effects sharing its `change_id` into `touched` |
| 3 | `effects.go` `best` | For each, finds a sibling with a `request_id` and the tool call with that `call_id`: `native-reference`, confidence 1 |
| 4 | `effects.go` `relink` | `r.Into(effect, caused)` returns the held `actor-time` edge. The new edge gets `Supersedes` and a `Reason` |
| 5 | `link.go`, insert | `EdgeID` includes the superseded id; the row is inserted with `supersedes` and `supersede_reason` |
| 6 | `internal/view/correct.go` `correct` | The parent changed. If a read or an earlier finding touched the old edge, a `correction` finding is raised with a derived id |
| 7 | Later reads | `chain.Query` as of now sees the new edge; as of before sees the old one |

### 13.6 Verifying the log

`verify.Run` in `internal/verify/verify.go`, called by `audit-verify`:

| Step | What is checked |
| --- | --- |
| 1 | Checkpoints are read from the anchor in sequence order, starting at 1 |
| 2 | Each names the right tenant and sequence, and its signature verifies against the public key from the anchor or `--public-key` |
| 3 | `previous_chain_root` equals the last checkpoint's `chain_root`, and `ComputeChainRoot` reproduces its own |
| 4 | The copy in the evidence store is byte-identical to the anchor's |
| 5 | Ingest sequences are contiguous across segments |
| 6 | `checkSegment`: the segment decodes, its tree root and line count match the checkpoint, every line is canonical JSON and belongs to the tenant. A missing segment needs a valid tombstone |
| 7 | Segments in the store that no checkpoint lists are reported as not yet sealed, which is not a failure |

`verify.Export` checks an export file the same way but from the proofs it carries: each event's leaf hash, its audit path to the tree root, and the signed checkpoint that holds that root.

### 13.7 Asking a question that produces a pack

| Step | File and function | What happens |
| --- | --- | --- |
| 1 | `internal/api/chains.go` `question` | `pack.FindQuestion(name)`; authorise and record with the question's name |
| 2 | `internal/view/graph.go` `NewGraph` | Gives the question read-only access: `ByKey`, `ByClass`, `Into`, `Chain`, `Owned`, `Coverage`, `Summary`, `Calibration`, `Findings` |
| 3 | `internal/pack/platform/platform.go` `Attestation.Answer` | Coverage through the period's end, event counts with the sealing checkpoint, open findings, gaps |
| 4 | `chains.go`, tail | The consequence kind is `pack`, so `evidencepack.Seal` is called |
| 5 | `internal/evidencepack/pack.go` `Seal` | Pack id = hash of the canonical body; signed with the tenant key; `Put` at `t/<tenant>/pack/<id>.json`; an existing object is not an error |

## 14. What holds each guarantee in place

| Guarantee | Mechanism | Test |
| --- | --- | --- |
| An acknowledged event is stored | Ingest answers after `Put`; collector queue is fsynced | `test/e2e/fault_test.go`, `collector_test.go` |
| An unclassified event is not stored | Generated constructors; `ValidateEmitted` at collector and ingest | `internal/ingest` tests |
| Loss is visible | Sequence numbers, refusal and drop records, heartbeats | `internal/completeness` tests, the fault suite |
| The log cannot be changed unnoticed | Hash tree per segment, chained roots, signed checkpoints, anchor copy | `internal/verify`, `internal/seal` tests |
| Views can be rebuilt | Views are fed only from checkpoints; deterministic ids and times | Byte-identical chain after `rebuild` in `test/e2e` |
| An old answer does not change | As-of filter on edges, aliases, manifest, findings | `internal/chain`, `internal/identity`, `internal/coverage` tests |
| Claims are never edited | Database triggers on `edges` and `aliases` | `TestClaimsAreAppendOnly` |
| A read is recorded | `authorizeWith` records before serving | `internal/api` tests |
| Sensitive values are not stored readable | `auditredact`; `RequireRedacted` at ingest | `TestRedactionAndSigning` |
| A control class is never sampled | Registry lint; `sampledOut` | `TestSamplingFollowsTheClass` |
| Deletion leaves evidence | Tombstone before delete; verifier requires it | `TestRetentionHoldsAndTombstones` |
| Tenants cannot see each other | `tenant_id` filter everywhere; row-level security on PostgreSQL | `TestTenantIsolation` |

## 15. Limits of the implementation

These are properties of the code today.

- **Signing keys are files.** `seal.FileSigner` reads Ed25519 keys from a directory. `Signer` is an interface, but no KMS implementation exists.
- **The local directory store cannot refuse a delete** by someone with shell access. It makes files read-only; the verifier detects removal. Write-once enforcement needs S3 with object lock.
- **No per-tenant storage encryption.** Only fields marked sensitive are encrypted.
- **Connectors are generic.** All three read a paged JSON feed. None speaks a named vendor's API.
- **Sampled classes are not accounted for exactly.** Sampled-out events are not reported as loss, and nothing records which numbers were sampled out.
- **Findings are not rebuildable.** They live only in the database.
- **Coverage history depends on retention.** `source.checked` is an execution-class event; once retention removes it, coverage for that far back no longer shows when a source was heard from.
- **The columnar projection is a whole-file rewrite** per tenant (`columnar.Project`), checked against the index on six fixed queries. No columnar engine is wired in.
- **The OCSF validator covers three classes** and the base event's required attributes, not the full schema.
- **Thresholds are constants:** actor-and-time window (5 minutes), inferred-join starting confidences (0.95, 0.8), denial threshold (10), credential confidence (0.9).
- **The two older pages under `/ui/` take the grant as a query parameter.** It is stripped before the read is recorded, but it is still in the browser's address bar and history. The console under `/console/` uses a cookie instead.
- **The console changes a few settings only:** retention periods, viewer keys, and connecting an app. Legal holds, running retention, operator keys, the coverage manifest and two-person fields are command-line only. Giving out or removing a key is not itself written to the evidence log.
- **The console has no alert delivery.** Findings are shown on the page; nothing is emailed or pushed.
- **One linker cursor.** Resolvers and linkers run in one pass over events in ingest order; a slow linker delays every other.
