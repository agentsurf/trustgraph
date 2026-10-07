package db_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

func TestOpenRefusals(t *testing.T) {
	ctx := context.Background()
	for _, dsn := range []string{"", "mysql://x", "sqlite:", "trustgraph.db"} {
		if _, err := db.Open(ctx, dsn); err == nil {
			t.Errorf("opened %q", dsn)
		}
	}
	_, err := db.Open(ctx, "postgres://user:secret@127.0.0.1:1/nope?connect_timeout=2")
	if err == nil {
		t.Fatal("opened an unreachable database")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks the password: %v", err)
	}
	if _, err := db.Open(ctx, "ftp://user:secret@host/x"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("bad scheme error: %v", err)
	}
}

// Opening an existing database again applies nothing new and loses nothing.
func TestReopenKeepsData(t *testing.T) {
	ctx := context.Background()
	dsn := "sqlite:" + filepath.Join(t.TempDir(), "sub", "dir", "x.db")
	d, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.CreateTenant(ctx, d, "acme"); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err = db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tenants, err := control.Tenants(ctx, d)
	if err != nil || len(tenants) != 1 {
		t.Fatalf("%v %v", tenants, err)
	}
}

func TestRebind(t *testing.T) {
	q := `select a from t where b = ? and c = ?`
	if got := (&db.DB{Dialect: db.SQLite}).Rebind(q); got != q {
		t.Fatal(got)
	}
	if got := (&db.DB{Dialect: db.Postgres}).Rebind(q); got != `select a from t where b = $1 and c = $2` {
		t.Fatal(got)
	}
}

func TestTransactions(t *testing.T) {
	ctx := context.Background()
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		insert := `insert into checkpoints (tenant_id, seq, chain_root, signature, key_id, signed_at) values (?, ?, 'r', 's', 'k', 't')`
		// A failed transaction leaves nothing.
		boom := errors.New("boom")
		err := d.TenantTx(ctx, "tenant-a", func(tx *db.Tx) error {
			if _, err := tx.Exec(ctx, insert, "tenant-a", 1); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatal(err)
		}
		count := func(tenant string) (n int) {
			err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
				return tx.QueryRow(ctx, `select count(*) from checkpoints`).Scan(&n)
			})
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		if count("tenant-a") != 0 {
			t.Fatal("rolled-back row is visible")
		}
		for _, tenant := range []string{"tenant-a", "tenant-b"} {
			err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
				_, err := tx.Exec(ctx, insert, tenant, 1)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		// A query with rows works through the wrapper.
		err = d.TenantTx(ctx, "tenant-a", func(tx *db.Tx) error {
			rows, err := tx.Query(ctx, `select seq from checkpoints where tenant_id = ?`, "tenant-a")
			if err != nil {
				return err
			}
			defer rows.Close()
			n := 0
			for rows.Next() {
				n++
			}
			if n != 1 {
				t.Errorf("%d rows", n)
			}
			return rows.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

// On PostgreSQL the database itself refuses another tenant's rows, even to a
// query that forgets its tenant filter. This needs a role that is not a
// superuser, because a superuser bypasses row-level security.
func TestRowLevelSecurity(t *testing.T) {
	dsn := testkit.PostgresDSN(t)
	if dsn == "" {
		t.Skipf("set %s to run against PostgreSQL", testkit.PostgresEnv)
	}
	ctx := context.Background()
	owner, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	const role = "tg_test_app"
	stmts := []string{
		`do $$ begin if not exists (select from pg_roles where rolname = '` + role + `') then create role ` + role + ` nosuperuser nobypassrls; end if; end $$`,
		`grant select, insert, update, delete on all tables in schema public to ` + role,
	}
	for _, s := range stmts {
		if _, err := owner.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	insert := `insert into checkpoints (tenant_id, seq, chain_root, signature, key_id, signed_at) values (?, 1, 'r', 's', 'k', 't')`
	as := func(tenant string, fn func(tx *db.Tx) error) error {
		return owner.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			if _, err := tx.Exec(ctx, `set local role `+role); err != nil {
				return err
			}
			return fn(tx)
		})
	}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		if err := as(tenant, func(tx *db.Tx) error { _, err := tx.Exec(ctx, insert, tenant); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// No tenant filter in the query: the policy is what limits it.
	var seen []string
	err = as("tenant-a", func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select tenant_id from checkpoints`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			rows.Scan(&s)
			seen = append(seen, s)
		}
		return rows.Err()
	})
	if err != nil || len(seen) != 1 || seen[0] != "tenant-a" {
		t.Fatalf("tenant-a sees %v (%v)", seen, err)
	}
	// Writing a row for another tenant is refused.
	err = as("tenant-a", func(tx *db.Tx) error { _, err := tx.Exec(ctx, insert, "tenant-c"); return err })
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant insert: %v", err)
	}
	// Changing another tenant's row touches nothing.
	err = as("tenant-a", func(tx *db.Tx) error {
		res, err := tx.Exec(ctx, `update checkpoints set chain_root = 'x' where tenant_id = ?`, "tenant-b")
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			t.Errorf("updated %d rows of another tenant", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// With no tenant set, tenant data is invisible.
	var n int
	err = owner.ControlTx(ctx, func(tx *db.Tx) error {
		if _, err := tx.Exec(ctx, `set local role `+role); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select count(*) from checkpoints`).Scan(&n)
	})
	if err != nil || n != 0 {
		t.Fatalf("control transaction sees %d tenant rows (%v)", n, err)
	}
}
