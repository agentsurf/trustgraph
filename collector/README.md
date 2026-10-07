# The audit collector

An OpenTelemetry Collector distribution that runs beside a customer's services. The SDKs only build events; the collector does everything hard, once.

| Step | Component | What it does |
| --- | --- | --- |
| Receive | `otlp` receiver | Takes events from the SDKs on localhost |
| Receive | `file_log` receiver | Reads events that a service writes as lines of JSON |
| Validate | `auditvalidate` processor | Refuses an event that does not fit the class registry, back to the caller |
| Redact | `auditredact` processor | Encrypts each sensitive field to the tenant's re-identification key |
| Spool | `file_storage` extension | Keeps the queue on disk, synced. A local acknowledgement means the event is on disk |
| Sign and send | `auditexport` exporter | Signs each event with the emitter's enrolled key and sends the batch to ingest. A batch leaves the queue only when ingest acknowledges it |

## Build

```sh
make collector        # bin/auditcol, from collector/builder.yaml
```

## Enrol

```sh
auditd keygen --out collector.key                       # on the machine the collector runs on
auditd emitter create --tenant <tenant> --name <name> --public-key <public_key>
```

Only the public half leaves the machine. Ingest then refuses anything this emitter did not sign.

## Run as a node agent

One collector per machine, serving every service on it. Use this by default.

```sh
export AUDITCOL_LISTEN=127.0.0.1:4318
export AUDITCOL_SPOOL_DIR=/var/lib/auditcol/spool
export AUDITCOL_QUEUE_SIZE=100000
export AUDITCOL_INGEST=https://ingest.example.com
export AUDITCOL_TOKEN=<the emitter token>
export AUDITCOL_SIGNING_KEY_FILE=/etc/auditcol/collector.key
export AUDITCOL_REIDENTIFY_PUBLIC_KEY=<printed by auditd tenant create>
export AUDITCOL_LINES_GLOB='/var/log/audit/*.log'
auditcol --config collector/config/node-agent.yaml
```

## Run as a sidecar

One collector beside a single service, on a machine shared with others. It takes the same settings without `AUDITCOL_LINES_GLOB`, and uses `collector/config/sidecar.yaml`. Give it a spool directory on a volume that outlives the container, or a restart loses what was acknowledged.

## Rules that must not be relaxed

- **No `batch` processor in the pipeline.** It acknowledges before the event is on disk.
- **`fsync: true` on `file_storage`.** Without it an acknowledged event can be lost in a crash.
- **`block_on_overflow: false` on the queue.** A full queue must answer at once, so a fail-closed emit fails and the business action does not proceed.
- **The collector listens on localhost only.** It accepts events without a credential; the network boundary is the machine.

## What happens when

| Situation | Result |
| --- | --- |
| Ingest or the network is down | Events wait in the spool and are sent when it returns |
| The spool is full | Fail-closed emits are refused. Fail-open events are shed |
| The collector is killed | Everything it acknowledged is still on disk and is sent after restart |
| The collector's key is not the enrolled one | Ingest refuses the batch whole. The events stay in the spool until the key is put right |
| An event does not fit the registry | It is refused back to the SDK. A line read from a file is dropped and logged |
