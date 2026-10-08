# trustgraph

A hosted audit and trace service built around one write-once evidence log, with every index, link and metric a view that can be rebuilt from it.

The governing documents are in `docs/`:

- `audit-service-design-v1.md`: the design. The implementation must not drift from it.
- `audit-service-implementation-v1.md`: stack, layout, contracts and milestones.
- `audit-service-staged-delivery-v1.md`: what each stage delivers and how it is tested.
- `architecture.md`: the service as built, written from the code: what runs, where data lives, the critical flows with diagrams, and code walkthroughs.
- `deploy-and-integrate.md`: deploy from nothing and audit your own service.

Work is delivered in stages 0 to 9, one pull request per stage.

## Run it

One binary runs everything. With no settings it keeps the evidence log, the anchor and a SQLite database in one data directory.

```sh
make build
./bin/auditd tenant create --name acme          # prints tenant_id and the public key
./bin/auditd emitter create --tenant acme --name collector-1   # prints the token, once
./bin/auditd all                                # ingest on 127.0.0.1:4318, and the sealer

export TRUSTGRAPH_TENANT=<tenant_id> TRUSTGRAPH_TOKEN=<token>
./bin/audit-sample send --direct --count 10
./bin/audit-verify --tenant $TRUSTGRAPH_TENANT
```

That posts straight to ingest. A real service uses an SDK, which hands each event to the local collector; see `collector/README.md`.

**Prefer a browser?** The service has a console at `/console/` on the read API's address: traces by service in plain words, each trace step by step, and settings. Sign in with a read grant's token.

**New here?** `docs/deploy-and-integrate.md` walks through deploying the service from nothing and auditing your own service, with working samples in `examples/`.

For a guided run with both, a clean start and a teardown, use the lab in `deploy/lab/`: `preflight.sh`, `up.sh`, `seed.sh`, `smoke.sh`, `down.sh`.

**Production settings.** Each is a flag and an environment variable.

| Setting | Default | Production |
| --- | --- | --- |
| `--db`, `TRUSTGRAPH_DB` | SQLite in the data directory | `postgres://user:password@host/database` |
| `--evidence`, `TRUSTGRAPH_EVIDENCE` | A local directory | `s3://bucket?endpoint=host:9000&region=...` with object lock enabled |
| `--anchor`, `TRUSTGRAPH_ANCHOR` | A local directory | A bucket the customer owns |
| `--keys-dir`, `TRUSTGRAPH_KEYS_DIR` | In the data directory | A directory only the sealer can read |

In production run `auditd ingest`, `auditd sealer`, `auditd worker` and `auditd api` as separate processes. Ingest depends on the evidence store alone: it keeps accepting events, and can restart, while the database is down.

## Working in the repository

```sh
make build     # the binaries, in bin/
make collector # the audit collector, bin/auditcol
make gen       # regenerate SDK constructors from registry/
make check     # everything a change must pass
make bundle    # the lab bundle for outside testers, in dist/
```

`make check` always tests on SQLite. It also tests on PostgreSQL when one is reachable, and on S3 when `TRUSTGRAPH_TEST_S3_ENDPOINT` is set; its last line says which were covered.

| Path | Holds |
| --- | --- |
| `registry/` | Class definitions, one YAML file per class. Built into the binary |
| `docs/spec/` | The frozen contracts, the hash test vectors and the read API description (`openapi.yaml`) |
| `migrations/` | The database schema, for SQLite and PostgreSQL |
| `cmd/` | `auditd`, `audit-verify`, `audit-sample`, `audit-lint`, `audit-gen` |
| `collector/` | The audit collector: its components, build manifest and configurations |
| `internal/` | Contract, registry, object store, segments, ingest, sealer, completeness, index, edges and chains, identity resolution, pull connectors, coverage, evidence packs, packs, read grants, read API, verifier |
| `sdk/` | Python, TypeScript and Go SDKs: class constructors and the emitter |
| `deploy/lab/` | The lab: one binary and a few scripts |
| `examples/` | A small order service in Python, Node and Go that audits what it does |
| `test/acceptance/` | Human test checklists, one per stage |
| `test/e2e/` | Tests that run the built binaries as separate processes |

## Stages

| Stage | Delivers | State |
| --- | --- | --- |
| 0 | Frozen contracts, registry, lint and code generation | Done |
| 1 | Ingest, evidence log, sealer, verifier | Done |
| 2 | Collector distribution, Python and TypeScript SDKs | Done |
| 3 | Completeness accounting, fault suite | Done |
| 4 | Hot index, audited reads, export | Done |
| 5 | Agent pack, first chain | Done |
| 6 | Identity, pull connectors | Done |
| 7 | Coverage, time, attestation pack | Done |
| 8 | Effects, inferred edges, supersession | Done |
| 9 | Retention, analytics, SIEM export, pages | Done |

## License

MIT. See `LICENSE`.
