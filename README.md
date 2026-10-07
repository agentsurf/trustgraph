# trustgraph

A hosted audit and trace service built around one write-once evidence log, with every index, link and metric a view that can be rebuilt from it.

The governing documents are in `docs/`:

- `audit-service-design-v1.md`: the design. The implementation must not drift from it.
- `audit-service-implementation-v1.md`: stack, layout, contracts and milestones.
- `audit-service-staged-delivery-v1.md`: what each stage delivers and how it is tested.

Work is delivered in stages 0 to 9, one pull request per stage.

## Working in the repository

```sh
make build     # bin/audit-lint and bin/audit-gen
make gen       # regenerate SDK constructors from registry/
make check     # everything a change must pass
```

| Path | Holds |
| --- | --- |
| `registry/` | Class definitions, one YAML file per class |
| `docs/spec/` | The frozen contracts and the hash test vectors |
| `cmd/` | `audit-lint`, `audit-gen` |
| `internal/` | Contract, registry and code generation |
| `sdk/` | Python, TypeScript and Go SDKs |
| `deploy/lab/` | The self-contained lab deployment |
| `test/acceptance/` | Human test checklists, one per stage |

## Stages

| Stage | Delivers | State |
| --- | --- | --- |
| 0 | Frozen contracts, registry, lint and code generation | Done |
| 1 | Ingest, evidence log, sealer, verifier | |
| 2 | Collector distribution, Python and TypeScript SDKs | |
| 3 | Completeness accounting, fault suite | |
| 4 | Hot index, audited reads, export | |
| 5 | Agent pack, first chain | |
| 6 | Identity, pull connectors | |
| 7 | Coverage, time, attestation pack | |
| 8 | Effects, inferred edges, supersession | |
| 9 | Retention, analytics, SIEM export, pages | |
