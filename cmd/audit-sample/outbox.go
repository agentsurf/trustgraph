package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// outboxSchema is the demo service's database: its own table, and the
// outbox the collector relays from.
const outboxSchema = `
create table if not exists accounts (id text primary key, status text not null, updated_at text not null);
create table if not exists audit_outbox (
  id      integer primary key autoincrement,
  class   text not null,
  seq     integer not null,
  event   text not null,
  sent_at text
);`

// outbox is a demo service with an outbox table. It changes a row and
// writes the audit event for the change in one transaction, then commits
// or rolls back. Record and reality commit together, or neither does.
func outbox(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample outbox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("db", "", "the demo service's SQLite database")
	commit := fs.Bool("commit", false, "commit the transaction")
	rollback := fs.Bool("rollback", false, "roll the transaction back, as a crash mid-action would")
	account := fs.String("account", "", "the account to change (default: a new one)")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || *tenant == "" || *commit == *rollback {
		fmt.Fprintln(stderr, "audit-sample: outbox needs --db, --tenant (or TRUSTGRAPH_TENANT) and one of --commit or --rollback")
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(*path), 0o755); err != nil {
		return fail(err)
	}
	db, err := sql.Open("sqlite", "file:"+*path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return fail(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, outboxSchema); err != nil {
		return fail(err)
	}
	if *account == "" {
		*account = "acct-" + hex.EncodeToString(randomBytes(3))
	}
	now := time.Now()
	change := "chg-" + hex.EncodeToString(randomBytes(4))

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback()
	// The change.
	if _, err := tx.ExecContext(ctx, `insert into accounts (id, status, updated_at) values (?, 'frozen', ?)
		on conflict (id) do update set status = 'frozen', updated_at = excluded.updated_at`, *account, contract.FormatTime(now)); err != nil {
		return fail(err)
	}
	// Its record, in the same transaction.
	draft, err := audit.RecordEffect(audit.RecordEffectParams{
		Core:   audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "demo-ledger"}}, Outcome: "succeeded", Resource: "account/" + *account},
		System: "demo-ledger", Record: "account/" + *account, Operation: "updated", ChangeID: change, Actor: "demo-ledger",
	})
	if err != nil {
		return fail(err)
	}
	ev := draft.Map()
	id := contract.NewUUIDv7(now)
	ev[contract.FieldID] = id
	ev[contract.FieldTenant] = *tenant
	ev[contract.FieldSourceID] = "demo-ledger"
	ev[contract.FieldEventTime] = contract.FormatTime(now)
	body, err := json.Marshal(ev)
	if err != nil {
		return fail(err)
	}
	// The sequence number is taken inside the transaction, so a rollback
	// gives it back and leaves no hole.
	if _, err := tx.ExecContext(ctx, `insert into audit_outbox (class, seq, event)
		values (?, (select coalesce(max(seq), 0) + 1 from audit_outbox where class = ?), ?)`, draft.Class(), draft.Class(), string(body)); err != nil {
		return fail(err)
	}
	what := "committed"
	if *commit {
		err = tx.Commit()
	} else {
		err = tx.Rollback()
		what = "rolled-back"
	}
	if err != nil {
		return fail(err)
	}
	var rows, events int
	if err := db.QueryRowContext(ctx, `select count(*) from accounts where id = ?`, *account).Scan(&rows); err != nil {
		return fail(err)
	}
	if err := db.QueryRowContext(ctx, `select count(*) from audit_outbox where event like ?`, "%"+change+"%").Scan(&events); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "transaction=%s\naccount=%s\nchange_id=%s\nevent_id=%s\naccount_rows=%d\noutbox_rows=%d\n", what, *account, change, id, rows, events)
	return 0
}
