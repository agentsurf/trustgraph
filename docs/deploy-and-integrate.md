# Deploy the audit service and audit your own service

This guide takes you from nothing to a running audit service with your own service sending audit events to it. It assumes no prior knowledge of the project. Every command is meant to be copied and run in order, in one terminal.

**What you will have at the end**

- The audit service running on your machine, storing a tamper-evident log.
- A collector running beside it, which your services send events to.
- A sample order service, in Python, Node or Go, that records every order before it places it.
- Your own event class, defined by you and flowing end to end.
- A console in the browser, for reading the audit trail without a terminal, and the access keys to sign in to it.
- The commands to read the log back and to prove it has not been altered.

**Time:** about 30 minutes. Most of it is the first build.

## 1. How the pieces fit

```text
 your service ──SDK──▶ collector (auditcol) ──▶ audit service (auditd) ──▶ evidence log
   "record this,        on the same machine;      ingest, seal, index,       files, signed
    then act"           keeps events on disk      read API                   every few seconds
```

| Piece | What it is | Where it listens in this guide |
| --- | --- | --- |
| `auditd` | The audit service. One program holds every role | Ingest on `127.0.0.1:4319`, read API on `127.0.0.1:4320` |
| `auditcol` | The collector. Runs beside your services, validates, encrypts sensitive fields, signs, and forwards | `127.0.0.1:4318` |
| SDK | A small library your service calls. Python, TypeScript and Go | Sends to the collector |
| `audit-verify` | Checks the log against its signatures. You run it; it trusts nothing but the files and a public key | |

Three ideas explain most of what follows.

- **Every event has a class.** A class is a small file that says what fields the event has and how it is treated. An event of an unknown class is refused.
- **A class is fail-closed or fail-open.** For a fail-closed class the SDK call returns only when the event is safely on disk. If it cannot be recorded, your code must not carry out the action. For a fail-open class the call never waits.
- **Reading is recorded too.** Every read needs a grant that expires, and every read is itself written to the log.

## 2. What you need

| Need | Check with | Notes |
| --- | --- | --- |
| macOS or Linux | | |
| Go 1.26 or later | `go version` | To build the service |
| `make`, `git`, `curl` | `make --version` | |
| Python 3.10 or later | `python3 --version` | For the Python sample. Nothing to install |
| Node 22.18 or later | `node --version` | Only for the Node sample |
| Ports 4318, 4319, 4320 and 18081 free | The command below | 18082 and 18083 too, for the Node and Go samples; 18090 for the stand-in app in section 10.11 |
| Network access during the build | | The first build downloads Go modules |

Check that the ports are free. This prints a line for any port that is taken:

```sh
for port in 4318 4319 4320 18081 18082 18083 18090; do
  (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && echo "port $port is in use"
done; echo "port check done"
```

You should see only `port check done`. If a port is in use, stop whatever holds it before going on, or see section 13.

## 3. Build

Run this from the root of the repository, the directory that holds `Makefile`.

```sh
make build collector
```

- It takes a few minutes the first time.
- The first time, it ends with a line that copies `collector/build/auditcol` into `bin/`.
- If the collector was built before and nothing has changed, it says ``make: Nothing to be done for `collector'.`` instead. That is fine: the program is already there.
- The programs are now in `bin/`: `auditd`, `auditcol`, `audit-verify`, `audit-sample` and two build tools.

Check that they are there:

```sh
ls bin/
```

You should see `audit-gen`, `audit-lint`, `audit-sample`, `audit-verify`, `auditcol` and `auditd`.

## 4. Choose where everything lives

Everything the service stores goes in one directory. The settings go in one file, `env.sh`, which you load in any new terminal.

The programs are copied there too. The running service then uses its own copy, and building again in the repository cannot disturb it.

```sh
export TG_REPO="$PWD"
export TG_HOME="$HOME/trustgraph-home"
mkdir -p "$TG_HOME/bin"
cp "$TG_REPO"/bin/* "$TG_HOME/bin/"
cat > "$TG_HOME/env.sh" <<EOF
export TG_REPO="$TG_REPO"
export TG_HOME="$TG_HOME"
export PATH="$TG_HOME/bin:\$PATH"
export TRUSTGRAPH_DATA_DIR="$TG_HOME/data"
export TRUSTGRAPH_LISTEN=127.0.0.1:4319
export TRUSTGRAPH_API_LISTEN=127.0.0.1:4320
export TRUSTGRAPH_ENDPOINT=http://127.0.0.1:4319
export TRUSTGRAPH_COLLECTOR=http://127.0.0.1:4318
export API=http://127.0.0.1:4320
EOF
source "$TG_HOME/env.sh"
```

Check that it worked:

```sh
which auditd
```

You should see a path ending in `bin/auditd`.

**Later, not now:** the block above has already loaded the settings into this terminal. Only when you open a *new* terminal do you need `source ~/trustgraph-home/env.sh`, and that file exists only once you have run the block above.

## 5. Create your tenant

A tenant is one customer of the audit service: here, you. Creating it makes its signing key.

```sh
auditd tenant create --name myco > "$TG_HOME/tenant.txt"
cat "$TG_HOME/tenant.txt"
echo "export TRUSTGRAPH_TENANT=$(sed -n 's/^tenant_id=//p' "$TG_HOME/tenant.txt")" >> "$TG_HOME/env.sh"
source "$TG_HOME/env.sh"
```

You should see four lines: `tenant_id`, `key_id`, `public_key` and `reidentify_public_key`.

- `public_key` is what anyone needs to check your log. It is not a secret.
- The private keys are in `$TG_HOME/data/keys/`. Keep that directory safe.

## 6. Start the audit service

```sh
nohup auditd all > "$TG_HOME/auditd.log" 2>&1 &
echo $! > "$TG_HOME/auditd.pid"
sleep 3
curl -s http://127.0.0.1:4319/healthz
curl -s http://127.0.0.1:4320/healthz
```

You should see `ok` twice. If not, read `$TG_HOME/auditd.log`; section 13 lists the common causes.

## 7. Enrol and start the collector

The collector signs every event with its own key. You make the key where the collector runs, and give the audit service only the public half.

```sh
auditd keygen --out "$TG_HOME/collector.key" > "$TG_HOME/collector-key.txt"
auditd emitter create --tenant myco --name collector \
  --public-key "$(sed -n 's/^public_key=//p' "$TG_HOME/collector-key.txt")" > "$TG_HOME/emitter.txt" 2>/dev/null
mkdir -p "$TG_HOME/lines"
cat > "$TG_HOME/collector.env" <<EOF
export AUDITCOL_LISTEN=127.0.0.1:4318
export AUDITCOL_SPOOL_DIR="$TG_HOME/spool"
export AUDITCOL_QUEUE_SIZE=100000
export AUDITCOL_INGEST=http://127.0.0.1:4319
export AUDITCOL_TOKEN=$(sed -n 's/^token=//p' "$TG_HOME/emitter.txt")
export AUDITCOL_SIGNING_KEY_FILE="$TG_HOME/collector.key"
export AUDITCOL_REIDENTIFY_PUBLIC_KEY=$(sed -n 's/^reidentify_public_key=//p' "$TG_HOME/tenant.txt")
export AUDITCOL_LINES_GLOB="$TG_HOME/lines/*.log"
EOF
chmod 600 "$TG_HOME/collector.env" "$TG_HOME/emitter.txt"
```

The service learns about a new credential within fifteen seconds. Wait, then start the collector.

```sh
sleep 16
( source "$TG_HOME/collector.env"
  nohup auditcol --config "$TG_REPO/collector/config/node-agent.yaml" > "$TG_HOME/collector.log" 2>&1 &
  echo $! > "$TG_HOME/collector.pid" )
sleep 3
grep -c "Everything is ready" "$TG_HOME/collector.log"
```

You should see `1`.

## 8. Give yourself a read grant

Nobody can read the log without a grant, and a grant always expires. Creating a grant prints a token, once. That token is the **access key**: it is what you send with an API request, and what you paste to sign in to the console (section 11.1). This one lasts a day.

```sh
auditd grant create --tenant myco --grantee me@myco.example --ttl 24h > "$TG_HOME/grant.txt" 2>/dev/null
echo "export TOKEN=$(sed -n 's/^token=//p' "$TG_HOME/grant.txt")" >> "$TG_HOME/env.sh"
chmod 600 "$TG_HOME/env.sh" "$TG_HOME/grant.txt"
source "$TG_HOME/env.sh"
```

When it expires, run the same three commands again after deleting the old `export TOKEN=` line from `env.sh`.

The key is stored in `env.sh` as `TOKEN`. To see it again later: `source ~/trustgraph-home/env.sh; echo $TOKEN`.

## 9. Test the deployment with the built-in samples

`audit-sample` plays a service. It sends three fail-closed events and four fail-open ones through the collector.

```sh
audit-sample emit --class sample.action --count 3 --note "a secret note"
audit-sample emit --class sample.view --count 4
```

You should see `recorded 3 of 3 fail-closed events; the business action ran 3 times` and `handed off 4 fail-open events, dropped 0`.

The service seals what it received every few seconds. Wait, then read the events back.

```sh
sleep 12
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=sample.action" | tr ',' '\n' | grep -E '"count"|"class"|"source_class"'
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=sample.action" | grep -c "a secret note"
```

You should see `"count":3`, three lines of `"class":"sample.action"`, three of `"source_class":"observed"`, and then `0`: the note is not readable in the log. The collector encrypted it before the event left the machine, and the service never saw it in the clear.

Now prove the log is intact.

```sh
audit-verify --tenant "$TRUSTGRAPH_TENANT"
```

You should see a count of checkpoints, segments and events, and a last line `verification passed`. The deployment works.

## 10. Audit your own service

There are four ways to get a system's actions into the audit log. Pick by what you can change and what you need to be able to prove.

| Way in | You change | Can an action happen unrecorded? | Use it for | Section |
| --- | --- | --- | --- | --- |
| Connect an app | Nothing. You give the address of its audit log | Yes: you get what the app chose to log | Sign-in providers, SaaS apps, anything you cannot change | 10.11 |
| A file of JSON lines | Your service appends a line per action | Yes: a bad or lost line is not noticed by the service | Existing services that already write a log | 10.10 |
| The SDK | A few lines at each action | No, for classes marked fail-closed: the action waits for the record | Services you own. The normal choice | 10.1 to 10.9 |
| An outbox table | Your service writes the record in the same database transaction as the change | No: both commit or neither does | Changes that must never be unrecorded, such as money movement | 10.10 |

The sections below take the SDK first, because it is what most services use.

### 10.1 The pattern

Your service does three things, and the order matters.

1. Build the event: who is acting, on what, with which outcome.
2. Hand it to the SDK. For a fail-closed class this waits until the event is on disk.
3. Only then carry out the action. If step 2 fails, do not.

```python
try:
    audit.order_placed(principal=[...], outcome="succeeded", order_id=order_id, amount=42.5, currency="EUR")
except NotRecorded:
    return error("the order was not placed")   # not recorded means not done
place_the_order()
```

The repository has the same small order service in three languages, in `examples/`. Each accepts `POST /orders`, records an `order.placed` event, and then keeps the order. Run one of them; you do not need all three.

### 10.2 Run the Python sample

```sh
cd "$TG_REPO"
PYTHONPATH=sdk/python nohup python3 examples/orders-python/app.py > "$TG_HOME/orders-python.log" 2>&1 &
echo $! > "$TG_HOME/orders-python.pid"
sleep 2
curl -s -X POST -H 'X-User: alice@myco.example' \
  --data '{"amount": 42.5, "customer_email": "bob@example.com"}' http://127.0.0.1:18081/orders; echo
```

You should see `{"order_id": "ord-...", "orders_placed": 1}`.

### 10.3 Run the Node sample (optional)

Node 22.18 or later runs TypeScript directly. Nothing to install.

```sh
cd "$TG_REPO"
nohup node examples/orders-node/app.ts > "$TG_HOME/orders-node.log" 2>&1 &
echo $! > "$TG_HOME/orders-node.pid"
sleep 2
curl -s -X POST -H 'X-User: carol@myco.example' \
  --data '{"amount": 10, "customer_email": "dave@example.com"}' http://127.0.0.1:18082/orders; echo
```

### 10.4 Run the Go sample (optional)

```sh
cd "$TG_REPO"
go build -o "$TG_HOME/orders-go" ./examples/orders-go
nohup "$TG_HOME/orders-go" > "$TG_HOME/orders-go.log" 2>&1 &
echo $! > "$TG_HOME/orders-go.pid"
sleep 2
curl -s -X POST -H 'X-User: erin@myco.example' \
  --data '{"amount": 7.25}' http://127.0.0.1:18083/orders; echo
```

### 10.5 See the orders in the audit log

```sh
sleep 12
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=order.placed" | tr ',' '\n' | grep -E '"count"|"source_id"|"order_id"|"resource"'
```

You should see one event for each order you placed, each with its `source_id` (`orders-python`, `orders-node` or `orders-go`), its `order_id` and its `resource`.

Look up everything one person did:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?principal=alice@myco.example" | tr ',' '\n' | grep -E '"count"|"class"'
```

The customer's email address is marked sensitive in the class, so it is not readable in the log:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=order.placed" | grep -c "bob@example.com"
```

You should see `0`.

### 10.6 Prove that an unrecorded order is not placed

Stop the collector and try to place an order.

```sh
kill "$(cat "$TG_HOME/collector.pid")"
sleep 2
curl -s -X POST -H 'X-User: alice@myco.example' --data '{"amount": 99}' http://127.0.0.1:18081/orders; echo
```

You should see `"error": "the order was not placed: it could not be recorded"`. The service refused, because it could not record. Start the collector again:

```sh
( source "$TG_HOME/collector.env"
  nohup auditcol --config "$TG_REPO/collector/config/node-agent.yaml" >> "$TG_HOME/collector.log" 2>&1 &
  echo $! > "$TG_HOME/collector.pid" )
sleep 3
curl -s -X POST -H 'X-User: alice@myco.example' --data '{"amount": 99}' http://127.0.0.1:18081/orders; echo
```

The order is placed again. The refused attempt is not lost either: the SDK reports it, and it appears in the completeness report in section 11.

### 10.7 Define your own event class

`order.placed` is defined in `registry/order/placed.yaml`. Read it: it is the whole definition.

```sh
cat "$TG_REPO/registry/order/placed.yaml"
```

| Line | Meaning |
| --- | --- |
| `class`, `version` | The name, and a number you raise when you change the fields |
| `retention_class` | `control` for decisions and changes, which are kept whole. `execution` for high-volume detail, which may be sampled and expired |
| `fail_closed` | `true`: the action waits for the record. `false`: the action never waits |
| `extension` | Your fields, each with a type. `required: true` makes the SDK refuse an event without it |
| `sensitive` | Fields the collector encrypts before the event leaves the machine |

Now add a class of your own. This one records a cancelled order.

```sh
cd "$TG_REPO"
cat > registry/order/cancelled.yaml <<'EOF'
class: order.cancelled
version: 1
owner: my-team
description: A customer order was cancelled.
retention_class: control
fail_closed: true
sampling: none
ocsf: null
extension:
  order_id: {type: string, required: true}
  reason:   {type: string, required: true}
sensitive: []
EOF
audit-lint registry/
```

You should see `registry/: 30 classes checked, ok`. If the file has a mistake, `audit-lint` names the file and what is wrong.

The SDKs are generated from the registry, and the service and the collector carry the registry inside them. Regenerate and rebuild, stop both, replace the service's copy of the programs, and start both again.

```sh
make gen && make build collector
kill "$(cat "$TG_HOME/auditd.pid")" "$(cat "$TG_HOME/collector.pid")"
sleep 3
rm -rf "$TG_HOME/bin" && mkdir -p "$TG_HOME/bin" && cp "$TG_REPO"/bin/* "$TG_HOME/bin/"
nohup auditd all >> "$TG_HOME/auditd.log" 2>&1 &
echo $! > "$TG_HOME/auditd.pid"
( source "$TG_HOME/collector.env"
  nohup auditcol --config "$TG_REPO/collector/config/node-agent.yaml" >> "$TG_HOME/collector.log" 2>&1 &
  echo $! > "$TG_HOME/collector.pid" )
sleep 4
```

Every SDK now has a function for your class: `order_cancelled` in Python, `orderCancelled` in TypeScript, `OrderCancelled` in Go. Use it:

```sh
cd "$TG_REPO"
PYTHONPATH=sdk/python python3 - <<'EOF'
import os
from trustgraph_audit import Emitter, Principal

with Emitter(tenant=os.environ["TRUSTGRAPH_TENANT"], source_id="orders-python",
             endpoint=os.environ["TRUSTGRAPH_COLLECTOR"]) as audit:
    audit.order_cancelled(
        principal=[Principal("human", "alice@myco.example"), Principal("service", "orders-python")],
        outcome="succeeded", resource="order/ord-123", order_id="ord-123", reason="customer changed their mind",
    )
print("recorded")
EOF
sleep 12
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=order.cancelled" | tr ',' '\n' | grep -E '"count"|"reason"'
```

You should see `recorded`, then `"count":1` and your reason.

**When you change a class later.** Adding an optional field is safe. Anything else, such as removing a field or making one required, needs a new `version` in a new file, so that events already written still fit the class they were written under.

### 10.8 Put it in your own service

| Language | Make the SDK available | Create the emitter once, at start-up |
| --- | --- | --- |
| Python | Put `sdk/python` on `PYTHONPATH`, or `pip install ./sdk/python` | `audit = Emitter(tenant=TENANT_ID, source_id="my-service")` |
| TypeScript | Import `sdk/typescript/src/index.ts` (Node 22.18 or later) | `const audit = new Emitter({ tenant: TENANT_ID, sourceId: "my-service" })` |
| Go | Import `github.com/agentsurf/trustgraph/sdk/go/audit` | `em, err := audit.NewEmitter(audit.Config{Tenant: tenantID, SourceID: "my-service"})` |

Then follow these rules.

- **One emitter per process.** Create it at start-up and close it at shutdown. Closing sends what is outstanding.
- **`source_id` names your service.** Use the same name every time; it is how you find your events later.
- **`principal` is a list, from who started it to who did it.** A person acting through your service is `[human, service]`. Write identifiers exactly as your system has them.
- **`outcome` is one of** `attempted`, `allowed`, `denied`, `succeeded`, `failed`.
- **Record before you act**, and treat a failed fail-closed record as a failed action.
- **Never put secrets or personal data in a field that is not marked `sensitive`.**

The three files in `examples/` are complete, working services of about sixty lines each. Copy the one in your language and replace the order with your own action.

### 10.9 Link events across services

When your service calls another, pass the chain id along. Both services' events then belong to one chain, and you can ask for the whole of it from any one event.

- On the way in, read it: `Correlation.from_headers(request.headers)`. The samples already do.
- On the way out, write it onto the outgoing request with `inject`.

Try it. The header `audit-chain-id` carries the id. A chain id is a version 7 UUID, which the SDK makes for you; a value that is not one is ignored and a new chain is started.

```sh
cd "$TG_REPO"
CHAIN=$(PYTHONPATH=sdk/python python3 -c "from trustgraph_audit import Correlation; print(Correlation.new_chain().chain_id)")
curl -s -X POST -H 'X-User: alice@myco.example' -H "audit-chain-id: $CHAIN" --data '{"amount": 5}' http://127.0.0.1:18081/orders; echo
sleep 12
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=order.placed&limit=1000" | grep -c "$CHAIN"
```

You should see `1`: the event carries the chain id you sent.

### 10.10 Two other ways in

Use these when you cannot call the SDK at the moment of the action.

**A file of JSON lines.** Your service appends one event per line to a file under `$TG_HOME/lines/`. The collector reads it. There is nobody to refuse the event to, so a bad line is dropped and logged; this path cannot be fail-closed.

```sh
audit-sample lines --count 2 >> "$TG_HOME/lines/service.log"
sleep 14
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?source=audit-sample-lines" | tr ',' '\n' | grep '"count"'
```

You should see `"count":2`.

**An outbox table.** Your service writes the event into its own database in the same transaction as the change, so both commit or neither does. The collector relays the table. This is the strongest guarantee, for changes that must never be unrecorded. Tell the collector where the database is and restart it:

```sh
audit-sample outbox --db "$TG_HOME/demo.db" --commit | head -n 3
cat >> "$TG_HOME/collector.env" <<EOF
export AUDITCOL_OUTBOX_DB="file:$TG_HOME/demo.db?mode=rw&_pragma=busy_timeout(5000)"
export AUDITCOL_OUTBOX_INSTANCE=outbox/demo-ledger
EOF
kill "$(cat "$TG_HOME/collector.pid")"
sleep 2
( source "$TG_HOME/collector.env"
  nohup auditcol --config "$TG_REPO/collector/config/node-agent.yaml" >> "$TG_HOME/collector.log" 2>&1 &
  echo $! > "$TG_HOME/collector.pid" )
sleep 14
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=record.effect" | tr ',' '\n' | grep -E '"count"|"emitter_instance"'
```

You should see `transaction=committed`, then `"count":1` and `"emitter_instance":"outbox/demo-ledger"`. The table your service must keep is described at the top of `collector/receiver/auditoutbox/auditoutbox.go`, and `cmd/audit-sample/outbox.go` is a working example of writing to it.

### 10.11 Connect an app, with no code

Some systems you cannot change: a sign-in provider, a SaaS application. If the system has an audit log you can read over HTTPS, the service can pull it. You change nothing in that system.

The repository includes a stand-in for such a system, so you can try this now. Start it; it serves an audit log from a file.

```sh
nohup audit-sample mock --listen 127.0.0.1:18090 --dir "$TG_HOME/mock" > "$TG_HOME/mock.log" 2>&1 &
echo $! > "$TG_HOME/mock.pid"
sleep 2
auditd connector add --tenant myco --name signin-provider --kind idp-audit --url http://127.0.0.1:18090/idp/audit
```

You should see `connector=signin-provider`. Now something happens in that system: an administrator grants a permission. This writes a line to its audit log, as the real system would.

```sh
audit-sample record --dir "$TG_HOME/mock" --feed idp --type grant \
  grant_id=g-1 subject=alice@myco.example permission=orders:refund standing=true actor=it-admin@myco.example
```

The service asks each connected app for new records every thirty seconds. Wait, then look.

```sh
sleep 45
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?class=iam.grant" | tr ',' '\n' | grep -E '"count"|"source_class"|"source_id"|"permission"'
```

You should see `"count":1`, `"permission":"orders:refund"`, `"source_id":"signin-provider"` and `"source_class":"attested"`.

- **`attested` means the service did not see this happen.** It is what the other system's log says, and is exactly as trustworthy as that log. Events from your own services say `observed`.
- **What kinds of app can be connected:** run `auditd connector kinds`. Each kind says what it brings in and what it cannot see.
- **For a real system,** give its audit log's address in `--url` and its access token in `--token`. A connector reads a paged JSON feed; the format is described at the top of `internal/pack/feed/feed.go`.
- **From the browser:** an administrator can do the same under Settings › Services and apps in the console (section 11.1).

## 11. Check on your audit trail

### 11.1 The console

The service has a console built in, for people who do not use a terminal. There is nothing extra to install or start: it is served by the audit service itself, on the same address as the read API.

**Open it.** Print the address and your access key, open the address in a browser, and paste the key when asked.

```sh
echo "Console:    $API/console/"
echo "Access key: $TOKEN"
```

With the settings in this guide the address is `http://127.0.0.1:4320/console/`.

**What you will see**

| Page | What it is for |
| --- | --- |
| Traces | On the left, everything that sends records: your services, AI agents and connected apps, each with when it was last heard from. On the right, what the selected one did, one row for each piece of work, in plain words. Search by person or action, and filter by result and period. A box headed "Needs attention" lists anything the service has found wrong by itself |
| A trace | Click a row. The work is shown step by step in the order it happened. Between steps it says how sure the link is: "Linked for certain", or "Likely linked" with a percentage. A step that could not be recorded is drawn with a dashed border and says why. A green badge says the records match the signed log |
| Settings | What is connected, how long records are kept, who has access and until when, what the service alerts on, and which fields are hidden |

**The kinds of access key.** A key is always for one organisation and always ends on a date.

| Kind | Lets the holder | How it is made |
| --- | --- | --- |
| Viewer | Look at traces and settings | `auditd grant create --tenant myco --grantee <who> --ttl <how long>`, or by an administrator in the console |
| Administrator | Also change settings in the console: retention, viewer keys, connected apps | `auditd grant create` with `--operator --reason <why>` |
| Limited to one service | Use the API for that service's records only. It cannot sign in to the console, which follows work across services | `auditd grant create` with `--source <service>` |

The key you made in section 8 is a viewer key. Make yourself an administrator's key as well, and keep it in `env.sh` as `ADMIN_TOKEN`:

```sh
auditd grant create --tenant myco --grantee admin@myco.example --operator \
  --reason "console administrator" --ttl 24h > "$TG_HOME/admin-grant.txt" 2>/dev/null
echo "export ADMIN_TOKEN=$(sed -n 's/^token=//p' "$TG_HOME/admin-grant.txt")" >> "$TG_HOME/env.sh"
chmod 600 "$TG_HOME/env.sh" "$TG_HOME/admin-grant.txt"
source "$TG_HOME/env.sh"
echo "Administrator key: $ADMIN_TOKEN"
```

To use it, click **Sign out** in the console and sign in again with this key. Settings then shows the forms for making changes.

**Give someone else access.** There are two ways.

- **From the console.** Signed in as an administrator, open Settings, find "Who can see traces", type the person's name or email address, choose how long, and click **Create access key**. The key is shown once on the page. Send it to them privately, with the console address. **Remove** beside a name withdraws that person's key at once.
- **From the command line.** This prints a viewer key for a colleague that lasts a week:

```sh
auditd grant create --tenant myco --grantee colleague@myco.example --ttl 168h 2>/dev/null | sed -n 's/^token=//p'
```

**Things to know**

- A key is shown once, when it is made. If it is lost, make a new one and remove the old.
- The longest a key can last is 90 days. When it runs out, the console sends the person back to the sign-in page and says so.
- Every page opened in the console is recorded in the log, as any other read is. Settings has a link, "See who viewed what".
- The console works on this machine's address only, as set up here. To let others reach it, the read API's address must be reachable from their machines and should be behind HTTPS; see the production settings in section 12.

Check from the terminal that the console is answering, and that your key is accepted:

```sh
curl -s -o /dev/null -w "sign-in page: %{http_code}\n" "$API/console/signin"
curl -s --cookie "tg_console=$TOKEN" "$API/console/" | grep -o 'signed in as [^<]*' | head -n 1
```

You should see `sign-in page: 200` and `signed in as me@myco.example`.

### 11.2 From the command line

**Is anything missing?** Every event takes a number before it is sent, so a gap is visible.

```sh
auditd completeness --tenant myco | tail -n 3
```

You should see a last line `every sequence is complete: each number issued was seen, refused or reported dropped`. The order that was refused in section 10.6 is counted under `dropped`: it was reported, not lost.

**Has the service found a problem by itself?**

```sh
auditd findings --tenant myco
```

`0 open findings` is the normal answer. A `loss` finding means events were issued and never arrived.

**Tell the service what your sources are.** The coverage manifest says what each source sends and what it cannot see, so that "nothing happened" can be told apart from "we could not see".

```sh
auditd coverage declare --tenant myco --source orders-python --arrives sdk \
  --emits order.placed,order.cancelled --cannot-see "orders entered by hand in the back office"
auditd coverage show --tenant myco
```


**Hand someone the evidence.** An export carries each event with a proof that it is in the signed log. Anyone can check it with the public key alone.

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/export?class=order.placed" > "$TG_HOME/orders-export.jsonl"
audit-verify --export "$TG_HOME/orders-export.jsonl"
```

You should see `export verification passed`.

**Check the whole log**, at any time:

```sh
audit-verify --tenant "$TRUSTGRAPH_TENANT" | tail -n 1
```

## 12. Running it day to day

**Stop everything.** Stop your services first, then the collector, then the audit service.

```sh
for name in orders-python orders-node orders-go mock collector auditd; do
  [ -f "$TG_HOME/$name.pid" ] && kill "$(cat "$TG_HOME/$name.pid")" 2>/dev/null
done
sleep 3
```

Your shell may print `Terminated` for each one. That is expected.

**Start it again.** Nothing is lost by a restart; the log is on disk.

```sh
source "$HOME/trustgraph-home/env.sh"
nohup auditd all >> "$TG_HOME/auditd.log" 2>&1 &
echo $! > "$TG_HOME/auditd.pid"
( source "$TG_HOME/collector.env"
  nohup auditcol --config "$TG_REPO/collector/config/node-agent.yaml" >> "$TG_HOME/collector.log" 2>&1 &
  echo $! > "$TG_HOME/collector.pid" )
sleep 4
curl -s http://127.0.0.1:4320/healthz
audit-verify --tenant "$TRUSTGRAPH_TENANT" | tail -n 1
```

You should see `ok` and `verification passed`. Stop it again when you are done with this guide:

```sh
kill "$(cat "$TG_HOME/collector.pid")" "$(cat "$TG_HOME/auditd.pid")"
```

**Where things are**

| Path under `$TG_HOME` | What it is | If you lose it |
| --- | --- | --- |
| `data/evidence/` | The log itself. Files are written once and made read-only | The record is gone |
| `data/anchor/` | Copies of the signed checkpoints, and your public key. In production this is storage you own, separate from the service | The log can no longer be proven intact |
| `data/keys/` | Your tenant's private keys | New events cannot be sealed; encrypted fields cannot be read |
| `data/trustgraph.db` | The index. A view, rebuilt from the log with `auditd rebuild --tenant myco` | Nothing: rebuild it |
| `spool/` | Events the collector has accepted and not yet delivered | Those events |
| `collector.key`, `collector.env` | The collector's signing key and credential | Enrol a new collector |

**Start over from nothing.** This deletes the log.

```text
chmod -R u+w ~/trustgraph-home && rm -rf ~/trustgraph-home
```

**Production settings.** The defaults above need nothing installed. For production, set these before `auditd tenant create` and keep them set for every `auditd` command.

| Setting | Default | For production |
| --- | --- | --- |
| `TRUSTGRAPH_DB` | SQLite in the data directory | `postgres://user:password@host/database` |
| `TRUSTGRAPH_EVIDENCE` | A local directory | `s3://bucket?endpoint=host:9000&region=...`, with object lock enabled on the bucket |
| `TRUSTGRAPH_ANCHOR` | A local directory | A bucket you own, in a different account from the service |
| `TRUSTGRAPH_KEYS_DIR` | In the data directory | A directory only the service can read |

- Run the roles as separate processes: `auditd ingest`, `auditd sealer`, `auditd worker`, `auditd api`, `auditd connector`.
- Run one collector on every machine that runs your services. It listens on localhost only and accepts events without a password, so do not expose its port.
- Put the read API behind TLS.

## 13. When something goes wrong

| What you see | Likely cause | What to do |
| --- | --- | --- |
| `curl` to `/healthz` prints nothing | `auditd` is not running, or a port is taken | `tail "$TG_HOME/auditd.log"`. If it says `cannot listen`, change the port in `env.sh` and in `collector.env` |
| A sample service does not answer | Its port is taken, or it stopped | Read its log in `$TG_HOME`. To use another port, start it with `ORDERS_PORT=<port>` in front of the command |
| `command not found: auditd` | `env.sh` is not loaded | `source ~/trustgraph-home/env.sh` |
| A program prints `Killed: 9` as soon as it starts (macOS) | Its file was overwritten in place after it had been run | Replace the copy: `rm -rf "$TG_HOME/bin" && mkdir -p "$TG_HOME/bin" && cp "$TG_REPO"/bin/* "$TG_HOME/bin/"` |
| The service stopped by itself after you ran `make` | It was running from the repository's `bin/`, which the build replaced | Run it from `$TG_HOME/bin` as section 4 sets up, then start it again as in section 12 |
| A connected app shows no records | Its address or token is wrong, or it has nothing new | `grep connector "$TG_HOME/auditd.log"` shows the reason once; `auditd connector list` shows how far it has read |
| `source: no such file or directory: .../trustgraph-home/env.sh` | Section 4 has not been run yet | Run the first block of section 4 from the repository root |
| `audit-sample emit` says the action did NOT run | The collector is not running | `tail "$TG_HOME/collector.log"`, then start it as in section 7 |
| The collector log repeats `401` or `not enrolled` | The service has not yet loaded the collector's credential, or the token is wrong | Wait fifteen seconds. If it persists, repeat section 7 with a new emitter name |
| An event is refused with `is not a registered class` | The class is not in the registry the service and collector were built with | Section 10.7: add the class, `make gen && make build collector`, restart both |
| An event is refused with a field name | A required field is missing or has the wrong type | The message names the field; fix the call |
| A read answers `"reason":"expired"` | Your grant is older than its time limit | Section 8 |
| The console says "That access key is not known" | The key was not copied whole, or belongs to another deployment | `echo $TOKEN` after `source ~/trustgraph-home/env.sh`, and paste all of it |
| The console says "That access key has run out" | The key is past its end date | Make a new one: section 8 for a viewer key, section 11.1 for an administrator's |
| The console says the key "covers only part of the records" | It was made with `--source` or `--class` | Make a key without those limits |
| The browser cannot open the console | The audit service is not running, or you are on another machine | `curl -s $API/healthz` should print `ok`; section 12 to start it |
| Settings shows no forms | You are signed in with a viewer key | Sign out, and sign in with the administrator's key |
| A read answers `"reason":"no_grant"` | `$TOKEN` is empty | `source ~/trustgraph-home/env.sh` |
| An event you sent is not in a read | It has not been sealed yet | Wait ten seconds and read again |
| `audit-verify` reports a segment `has been altered` or `is missing` | A file in `data/evidence/` was changed or deleted | This is what the verifier is for. Treat it as an incident; the message names the file |
