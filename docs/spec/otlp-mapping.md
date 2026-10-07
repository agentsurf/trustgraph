# Event to OTLP mapping (frozen at stage 0)

Events travel as OTLP, one log record per event, from SDK to collector and from collector to ingest.

| Core field | OTLP log record |
| --- | --- |
| `class` | Event name |
| `class_version` | Attribute `audit.class_version` (integer) |
| `id` | Attribute `audit.id` |
| `tenant` | Attribute `audit.tenant` |
| `source_id` | Resource attribute `service.name` |
| `emitter_instance` | Resource attribute `service.instance.id` |
| `emitter_seq` | Attribute `audit.seq` (integer) |
| `event_time` | Timestamp |
| `principal` | Attribute `audit.principal`: a list of maps with `kind`, `id` and optional `system` |
| `action` | Attribute `audit.action` |
| `outcome` | Attribute `audit.outcome` |
| `resource` | Attribute `audit.resource` |
| `authority` | Attribute `audit.authority` |
| `correlation.trace_id`, `correlation.span_id` | The record's trace id and span id fields |
| `correlation.chain_id` | Attribute `audit.chain_id` |
| `correlation.request_id` | Attribute `audit.request_id` |
| `extension` | Body, as a map |
| `payload_ref`, `payload_hash` | Attributes `audit.payload_ref`, `audit.payload_hash` |
| `redactions` | Attribute `audit.redactions` (list of strings) |
| `emitter_signature.key_id`, `emitter_signature.sig` | Attributes `audit.sig_key_id`, `audit.sig` |

Rules:

- An optional field that is absent has no attribute. It is never sent as an empty string.
- The tenant in `audit.tenant` must match the tenant of the emitter's credential. Ingest refuses a mismatch.
- Fields stamped at ingest are never carried on the wire from an emitter.
- A record with no event name, or with an event name that is not a registered class, is refused.
