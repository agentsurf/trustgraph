// Package db opens the database that holds the control plane and the views.
// SQLite is the default, so one binary works with nothing else installed;
// PostgreSQL is the production choice. The same SQL runs on both.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"github.com/agentsurf/trustgraph/migrations"
)

const (
	SQLite   = "sqlite"
	Postgres = "postgres"
)

// DB is a database handle that knows its dialect.
type DB struct {
	*sql.DB
	Dialect string
}

// Open connects and brings the schema up to date. The DSN is either
// "sqlite:<path>" or a "postgres://" URL.
func Open(ctx context.Context, dsn string) (*DB, error) {
	var d *DB
	switch {
	case strings.HasPrefix(dsn, "sqlite:"):
		path := strings.TrimPrefix(dsn, "sqlite:")
		if path == "" {
			return nil, errors.New("sqlite: needs a file path")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		// WAL lets readers run beside the one writer; a writer waits rather
		// than failing when another holds the lock.
		conn, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate")
		if err != nil {
			return nil, err
		}
		d = &DB{DB: conn, Dialect: SQLite}
	case strings.HasPrefix(dsn, "postgres://"), strings.HasPrefix(dsn, "postgresql://"):
		conn, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, err
		}
		d = &DB{DB: conn, Dialect: Postgres}
	default:
		return nil, fmt.Errorf("database %q must be sqlite:<path> or a postgres:// URL", redact(dsn))
	}
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, fmt.Errorf("database is not reachable: %w", err)
	}
	if err := d.migrate(ctx); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func redact(dsn string) string {
	if i := strings.Index(dsn, "@"); i >= 0 {
		if j := strings.Index(dsn, "://"); j >= 0 && j < i {
			return dsn[:j+3] + "…" + dsn[i:]
		}
	}
	return dsn
}

// schemaLock is the PostgreSQL advisory lock that serialises schema setup,
// so that several roles starting at once do not change the schema together.
const schemaLock = 7421995301

func (d *DB) migrate(ctx context.Context) error {
	dialect := goose.DialectSQLite3
	if d.Dialect == Postgres {
		dialect = goose.DialectPostgres
		// A session lock, held on one connection for the whole setup.
		conn, err := d.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, `select pg_advisory_lock($1)`, schemaLock); err != nil {
			return fmt.Errorf("schema lock: %w", err)
		}
		defer conn.ExecContext(context.Background(), `select pg_advisory_unlock($1)`, schemaLock)
	}
	p, err := goose.NewProvider(dialect, d.DB, migrations.FS)
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	if err := d.appendOnly(ctx); err != nil {
		return err
	}
	if d.Dialect == Postgres {
		return d.rowLevelSecurity(ctx)
	}
	return nil
}

// AppendOnlyTables are the claims: rows that are never edited. A correction
// is a new row that supersedes the old one.
var AppendOnlyTables = []string{"edges", "aliases"}

// appendOnly makes the database itself refuse an update or a delete on the
// claim tables. A rebuild of a tenant's views is the one thing that may
// delete, and only for a tenant it has named in view_rebuilds within the
// same transaction. It is safe to run again.
func (d *DB) appendOnly(ctx context.Context) error {
	const why = "is append-only: a correction is a new row that supersedes the old one"
	var stmts []string
	if d.Dialect == Postgres {
		var have int
		if err := d.QueryRowContext(ctx, `select count(*) from pg_trigger t join pg_class c on c.oid = t.tgrelid
			where t.tgname = 'append_only' and c.relname = any($1) and c.relnamespace = current_schema()::regnamespace`, AppendOnlyTables).Scan(&have); err != nil {
			return fmt.Errorf("append-only guard: %w", err)
		}
		if have == len(AppendOnlyTables) {
			return nil
		}
		stmts = append(stmts, `create or replace function append_only() returns trigger language plpgsql as $$
			begin
				if tg_op = 'DELETE' and exists (select 1 from view_rebuilds where tenant_id = old.tenant_id) then
					return old;
				end if;
				raise exception '% `+why+`', tg_table_name;
			end $$`)
		for _, t := range AppendOnlyTables {
			stmts = append(stmts,
				fmt.Sprintf(`drop trigger if exists append_only on %s`, t),
				fmt.Sprintf(`create trigger append_only before update or delete on %s for each row execute function append_only()`, t))
		}
	} else {
		for _, t := range AppendOnlyTables {
			stmts = append(stmts,
				fmt.Sprintf(`create trigger if not exists %s_no_update before update on %s begin select raise(abort, '%s %s'); end`, t, t, t, why),
				fmt.Sprintf(`create trigger if not exists %s_no_delete before delete on %s when not exists (select 1 from view_rebuilds where tenant_id = old.tenant_id)
					begin select raise(abort, '%s %s'); end`, t, t, t, why))
		}
	}
	for _, s := range stmts {
		if _, err := d.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("append-only guard: %w", err)
		}
	}
	return nil
}

// rowLevelSecurity makes PostgreSQL itself refuse a row of another tenant.
// A session sees only rows whose tenant_id equals the app.tenant_id setting,
// which Tx sets. It is safe to run again.
func (d *DB) rowLevelSecurity(ctx context.Context) error {
	for _, table := range migrations.TenantTables {
		// Already in place: change nothing, so a start takes no schema locks.
		var have int
		if err := d.QueryRowContext(ctx, `select count(*) from pg_policies p join pg_class c on c.relname = p.tablename
			where p.schemaname = current_schema() and p.tablename = $1 and p.policyname = 'tenant_isolation' and c.relrowsecurity and c.relforcerowsecurity`, table).Scan(&have); err != nil {
			return fmt.Errorf("row-level security on %s: %w", table, err)
		}
		if have > 0 {
			continue
		}
		stmts := []string{
			fmt.Sprintf(`alter table %s enable row level security`, table),
			fmt.Sprintf(`alter table %s force row level security`, table),
			fmt.Sprintf(`drop policy if exists tenant_isolation on %s`, table),
			fmt.Sprintf(`create policy tenant_isolation on %s using (tenant_id = current_setting('app.tenant_id', true)) with check (tenant_id = current_setting('app.tenant_id', true))`, table),
		}
		for _, s := range stmts {
			if _, err := d.ExecContext(ctx, s); err != nil {
				return fmt.Errorf("row-level security on %s: %w", table, err)
			}
		}
	}
	return nil
}

// Rebind turns ? placeholders into the dialect's form.
func (d *DB) Rebind(query string) string {
	if d.Dialect != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Tx is a transaction scoped to one tenant, or to the control plane.
type Tx struct {
	*sql.Tx
	d *DB
}

func (t *Tx) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.Tx.ExecContext(ctx, t.d.Rebind(query), args...)
}

func (t *Tx) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return t.Tx.QueryContext(ctx, t.d.Rebind(query), args...)
}

func (t *Tx) QueryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return t.Tx.QueryRowContext(ctx, t.d.Rebind(query), args...)
}

// TenantTx runs fn in a transaction that can see only one tenant's rows. Only
// one such transaction per tenant runs at a time, so a tenant's chain has one
// writer.
func (d *DB) TenantTx(ctx context.Context, tenant string, fn func(tx *Tx) error) error {
	return d.tx(ctx, tenant, fn)
}

// ControlTx runs fn in a transaction for the control plane. On PostgreSQL it
// sees no tenant data at all, because no tenant is set.
func (d *DB) ControlTx(ctx context.Context, fn func(tx *Tx) error) error {
	return d.tx(ctx, "", fn)
}

func (d *DB) tx(ctx context.Context, tenant string, fn func(tx *Tx) error) error {
	raw, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	tx := &Tx{Tx: raw, d: d}
	defer raw.Rollback()
	if d.Dialect == Postgres {
		if tenant != "" {
			if _, err := raw.ExecContext(ctx, `select set_config('app.tenant_id', $1, true)`, tenant); err != nil {
				return err
			}
			if _, err := raw.ExecContext(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "tenant:"+tenant); err != nil {
				return err
			}
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return raw.Commit()
}
