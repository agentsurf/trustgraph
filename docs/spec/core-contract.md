# Core event contract (frozen at stage 0)

Every event carries the same core, whatever emitted it. This is design §6.1 made exact. Other teams' code carries these names, so they change only by a new class version or a new contract version.

## 1. Fields set by the emitter

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `id` | string | yes | UUIDv7, lowercase. Unique at the source. The idempotency key |
| `class` | string | yes | A registered class. An unregistered class is refused |
| `class_version` | integer | yes | A registered version of that class |
| `tenant` | string | yes | The tenant the event belongs to: a lowercase UUID |
| `source_id` | string | yes | The emitting system |
| `emitter_instance` | string | yes | One running instance of the source |
| `emitter_seq` | integer | yes | Starts at 1. Rises by one per event, per instance and class |
| `event_time` | string | yes | The source's claim. RFC 3339, UTC, ending in `Z`, up to nine fractional digits |
| `principal` | list | yes | The actor chain as the source wrote it. Not empty. See 1.1 |
| `action` | string | yes | What was done. SDKs default it to the class name |
| `outcome` | string | yes | `attempted`, `allowed`, `denied`, `succeeded` or `failed` |
| `resource` | string | no | The thing acted on, as the source wrote it |
| `authority` | string | no | The permission, credential id or approval relied on |
| `correlation` | object | no | See 1.2 |
| `extension` | object | yes | Typed by the class schema. `{}` when the class has no fields |
| `payload_ref` | string | no | Where the content is held. Set together with `payload_hash` |
| `payload_hash` | string | no | `sha256:` plus 64 lowercase hex digits |
| `redactions` | list of strings | no | The sensitive fields the collector encrypted, each as `extension.<field>`. See 1.3 |
| `emitter_signature` | object | no | Added by the collector after redaction. See 1.4 |

No other top-level field is allowed. Class-specific data belongs in `extension`.

### 1.1 Principal

An ordered list, from the originating actor to the one that acted. Each entry:

| Field | Required | Rule |
| --- | --- | --- |
| `kind` | yes | `human`, `agent`, `sub-agent` or `service` |
| `id` | yes | The identifier exactly as the source wrote it. Never normalised |
| `system` | no | The identity space the id belongs to, such as `okta` |

### 1.2 Correlation

| Field | Rule |
| --- | --- |
| `trace_id` | W3C trace id: 32 lowercase hex digits, not all zero |
| `span_id` | W3C span id: 16 lowercase hex digits, not all zero |
| `chain_id` | The governance chain id: UUIDv7. See `correlation.md` |
| `request_id` | The id passed into an integration call |

### 1.3 Redaction

A class lists its sensitive extension fields. The collector encrypts each one before the event leaves the producer's environment, so the value never reaches the evidence log readable.

- The value is replaced by an envelope with exactly three fields: `enc`, which is always `x25519-xsalsa20-poly1305`; `key_id`, which names the tenant's re-identification key as `x25519:` plus 16 hex digits; and `ct`, the sealed value in base64.
- What is sealed is the canonical JSON of the value, so it opens to exactly what it was.
- The field's path is added to `redactions`. Only a sensitive field of the class may be listed, and a listed field must hold an envelope.
- Ingest refuses an event that carries a sensitive field in the clear.
- Opening an envelope needs the private key, its own grant and its own recorded event.

### 1.4 Emitter signature

The collector signs every event with the key enrolled for that emitter. This shows who authored the event.

| Field | Rule |
| --- | --- |
| `key_id` | `ed25519:` plus the first 16 hex digits of the SHA-256 of the public key |
| `sig` | Ed25519 signature, 128 hex digits |

- The signature covers the canonical JSON of the event as sent, without `emitter_signature` and without the fields ingest stamps.
- It is made after redaction, so it covers the encrypted form.
- It is made on the event as mapped from OTLP, where `event_time` is rendered from nanoseconds with no trailing zeros. That form is the same at the collector and at ingest.
- When an emitter has an enrolled key, ingest refuses an event that is unsigned or whose signature does not match.

## 2. Fields stamped at ingest

An emitter must not set these. Ingest refuses an event that carries one.

| Field | Meaning |
| --- | --- |
| `source_class` | `observed` or `attested` at ingest. `derived` and `absent` complete the four classes and are never merged with them |
| `retention_class` | Copied from the class at that version |
| `fail_closed` | Copied from the class at that version |
| `receipt_time` | When ingest received the event |
| `ingest_seq` | Position in the tenant's ingest order |
| `segment` | The segment that holds the event |
| `leaf_hash` | The event's leaf in the segment hash tree |

## 3. Canonical form and hash

- The canonical form of an event is canonical JSON, RFC 8785.
- The hash is SHA-256 over the canonical bytes, written as lowercase hex.
- Every JSON number is a double. An integer field holds a value within ±(2^53 − 1), which every language represents exactly.
- A strict parser refuses duplicate object keys, lone surrogates, invalid UTF-8 and trailing data.
- `docs/spec/vectors/canonical.json` holds the test vectors. Go, Python and TypeScript must give identical hashes: `audit-lint --vectors`.

## 4. Vocabulary

**CloudEvents.** The field names above are the contract. Where CloudEvents has an attribute for the same thing, the binding is fixed:

| Core field | CloudEvents attribute |
| --- | --- |
| `id` | `id` |
| `source_id` | `source` |
| `class` | `type` |
| `event_time` | `time` |
| `resource` | `subject` |
| `extension` | `data` |

A CloudEvents rendering sets `specversion` to `1.0` and carries the remaining core fields as extension attributes.

**OCSF.** Each class file has an `ocsf` field: the OCSF class it maps to, or null when the class is in the service's own namespace. Export uses that mapping. Agent runs, delegated grants and tool calls under borrowed authority stay in the service's own namespace.

## 5. Rules that do not change

- Adding a class is a reviewed change. Adding a field is additive forever. Removing a field is a new class version.
- SDK constructors are generated from the registry, one per class. There is no constructor that takes a class name.
- `audit-lint` runs in the emitting team's build, so a refusal is seen before shipping.
