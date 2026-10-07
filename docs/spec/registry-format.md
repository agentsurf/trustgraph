# Class registry file format (frozen at stage 0)

A class is a registry entry: schema for the extension, owner, retention class, sampling policy, fail-closed flag and sensitive fields. One YAML file holds one class at one version.

## 1. Location

```text
registry/<pack>/<name>.yaml          version 1
registry/<pack>/<name>.v<N>.yaml     version N, for N of 2 or more
```

`<name>` is the class name, or the class name without the pack prefix. So `agent.tool.call` lives in `registry/agent/tool.call.yaml`, and `audit.query` in `registry/platform/audit.query.yaml`.

## 2. Keys

All nine keys are required. `description` is the only optional key. Any other key is refused.

| Key | Value |
| --- | --- |
| `class` | Dotted lowercase name with at least two parts, such as `agent.tool.call` |
| `version` | Integer, 1 or more. Versions of a class run from 1 with no gaps |
| `owner` | The owning team |
| `retention_class` | `control`, `execution`, `payload` or `derived` |
| `fail_closed` | `true` or `false` |
| `sampling` | `none`, or `{rate, rule, rule_version}` with rate above 0 and at most 1 |
| `ocsf` | The OCSF class name in snake_case, or `null` for the service's own namespace |
| `extension` | Field name to definition. `{}` for none |
| `sensitive` | List of extension field names. `[]` for none |

A `control` class is never sampled: its `sampling` must be `none`.

## 3. Extension fields

```yaml
extension:
  tool:      {type: string, required: true}
  decision:  {type: enum, values: [allowed, denied], required: true}
  arguments: {type: payload_ref, description: "The call arguments"}
```

| Type | JSON value |
| --- | --- |
| `string` | A string |
| `integer` | A whole number within ±(2^53 − 1) |
| `number` | A finite number |
| `boolean` | true or false |
| `timestamp` | RFC 3339 UTC string ending in Z |
| `enum` | One of `values` |
| `payload_ref` | An object with exactly `ref` and `hash` |
| `string_list` | A list of strings |
| `object` | A JSON object |

- `required` defaults to false.
- Field names are lowercase with underscores. Names that are core constructor arguments or language keywords are reserved.
- An event may carry only the fields its class declares.

## 4. Change rules

`audit-lint --baseline <earlier registry>` enforces these.

- A registered class version is never removed.
- A field is never removed, retyped or changed between required and optional. That needs a new version.
- A new field on an existing version must be optional.
- An enum may gain values and never lose one.
- `retention_class` and `fail_closed` are fixed for a version, because ingest copies them onto each event.

## 5. Generated code

`audit-gen` writes one constructor per class, for the newest version, into each SDK. Two classes whose names differ only by `.` and `_` are refused, because they would generate the same constructor.
