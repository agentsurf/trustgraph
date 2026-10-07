# Stage 0 acceptance: frozen contracts

Stage 0 has no running service. The tests use the tools and the repository.

**Before you start**

- You need Go, Python 3.10 or newer, and Node.js 22.18 or newer.
- From the repository root, run `make build`. *Expect:* `bin/audit-lint` and `bin/audit-gen` exist.
- Record each step in `results-template.md`.

| # | Do | Expect |
| --- | --- | --- |
| 1 | `./bin/audit-lint registry/` | Exit 0. Prints `registry/: 10 classes checked, ok` |
| 2 | `cp registry/platform/audit.hold.yaml /tmp/copy.yaml`, delete its `owner` line, then `./bin/audit-lint /tmp/copy.yaml` | Exit 1. Names `/tmp/copy.yaml` and says `missing required key "owner"` |
| 3 | `./bin/audit-gen --lang python --out /tmp/gen-py` and open `/tmp/gen-py/classes.py` | One function per class: ten in all. Every argument is keyword-only. No function takes a class name |
| 4 | Save the event below as `/tmp/event.json`, then `./bin/audit-lint /tmp/event.json` | Exit 1. Says `class: "made.up.thing" is not a registered class` |
| 5 | Change `made.up.thing` to `audit.hold` and lint again | Exit 0. Prints `1 event checked, ok` |
| 6 | `./bin/audit-lint --vectors` | Exit 0. For every vector the `expected`, `go`, `python` and `typescript` lines are identical. Last line: `10 vectors identical in go, python, typescript` |
| 7 | In Python, from `sdk/python`: `from trustgraph_audit import Draft; Draft(object(), {"class": "made.up.thing"})` | `TypeError: build a Draft with a generated class constructor` |
| 8 | Edit `sdk/python/trustgraph_audit/classes.py` by hand, then `./bin/audit-gen --check`. Undo the edit afterwards with `./bin/audit-gen` | Exit 1. Names the file as out of date |
| 9 | Read `docs/spec/core-contract.md`, `otlp-mapping.md`, `correlation.md` and `registry-format.md` without the design open | You can say what every core field means, which header carries the chain id, and what makes a class file valid |
| 10 | `./deploy/lab/preflight.sh`, then `./deploy/lab/up.sh`, then `./deploy/lab/down.sh` (needs Docker) | Preflight passes or names exactly what to fix. Up says `this stage has no services to start`. Down says `lab: nothing left` |
| 11 | `make check` | Ends with `check: passed` |

**Event for step 4**

```json
{
  "id": "0199be2f-6a00-7c3a-9f41-2b6d8e0a1c55",
  "class": "made.up.thing",
  "class_version": 1,
  "tenant": "0199be00-0000-7000-8000-00000000ac3e",
  "source_id": "svc",
  "emitter_instance": "svc-1",
  "emitter_seq": 1,
  "event_time": "2026-10-06T14:02:00Z",
  "principal": [{"kind": "human", "id": "alice"}],
  "action": "audit.hold",
  "outcome": "succeeded",
  "extension": {"hold_id": "h1", "operation": "placed", "scope": {}}
}
```

A step passes only if every "Expect" holds. A correct result with a confusing message is a defect: note it.
