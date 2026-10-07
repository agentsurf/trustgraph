// Package testkit has helpers shared by tests: a database on each engine, a
// tenant with a signing key, and sample events.
package testkit

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/registry"
	"github.com/agentsurf/trustgraph/internal/seal"
	classes "github.com/agentsurf/trustgraph/registry"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// PostgresEnv names the variable holding a PostgreSQL URL for tests, such as
// postgres://localhost/postgres. Each test gets its own throwaway database.
const PostgresEnv = "TRUSTGRAPH_TEST_POSTGRES"

// Log discards log output.
func Log() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// SQLite opens a fresh SQLite database.
func SQLite(t testing.TB) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), "sqlite:"+filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// PostgresDSN creates a throwaway database and returns its URL, or "" when
// no PostgreSQL is configured for tests.
func PostgresDSN(t testing.TB) string {
	t.Helper()
	base := os.Getenv(PostgresEnv)
	if base == "" {
		return ""
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("tg_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("create database " + name); err != nil {
		admin.Close()
		t.Fatalf("%s is set but a test database cannot be created: %v", PostgresEnv, err)
	}
	t.Cleanup(func() {
		admin.Exec("drop database if exists " + name + " with (force)")
		admin.Close()
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// EachDB runs a test on SQLite, and on PostgreSQL when one is configured.
func EachDB(t *testing.T, fn func(t *testing.T, d *db.DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { fn(t, SQLite(t)) })
	t.Run("postgres", func(t *testing.T) {
		dsn := PostgresDSN(t)
		if dsn == "" {
			t.Skipf("set %s to run against PostgreSQL", PostgresEnv)
		}
		d, err := db.Open(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		fn(t, d)
	})
}

// Registry loads the registry built into the binary.
func Registry(t testing.TB) *registry.Registry {
	t.Helper()
	reg, probs := registry.LoadFS(classes.FS, "registry")
	if len(probs) > 0 {
		t.Fatalf("registry: %v", probs)
	}
	return reg
}

// Env is a tenant with stores, a signing key and an emitter credential.
type Env struct {
	DB       *db.DB
	Evidence *objstore.Dir
	Anchor   *objstore.Dir
	Signer   *seal.FileSigner
	Tenant   control.Tenant
	Emitter  control.Emitter
	Token    string
}

// NewEnv sets up one tenant on the given database.
func NewEnv(t testing.TB, d *db.DB) *Env {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	e := &Env{DB: d}
	var err error
	if e.Evidence, err = objstore.NewDir(filepath.Join(dir, "evidence")); err != nil {
		t.Fatal(err)
	}
	if e.Anchor, err = objstore.NewDir(filepath.Join(dir, "anchor")); err != nil {
		t.Fatal(err)
	}
	if e.Signer, err = seal.NewFileSigner(filepath.Join(dir, "keys")); err != nil {
		t.Fatal(err)
	}
	e.Tenant = e.AddTenant(t, "acme")
	if e.Emitter, e.Token, err = control.CreateEmitter(ctx, d, e.Tenant.ID, "collector-1", ""); err != nil {
		t.Fatal(err)
	}
	return e
}

// AddTenant registers another tenant with its own signing key.
func (e *Env) AddTenant(t testing.TB, name string) control.Tenant {
	t.Helper()
	tenant, err := control.CreateTenant(context.Background(), e.DB, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seal.CreateTenantKey(context.Background(), e.Signer, e.Anchor, tenant.ID); err != nil {
		t.Fatal(err)
	}
	return tenant
}

// Events builds n valid sample events for a tenant, alternating a control
// class and an execution class, with a sequence per class starting at first.
func Events(t testing.TB, tenant, instance string, first, n int) []map[string]any {
	t.Helper()
	who := []audit.Principal{{Kind: "human", ID: "alice@example.test", System: "okta"}, {Kind: "service", ID: "svc"}}
	var out []map[string]any
	for i := 0; i < n; i++ {
		var d audit.Draft
		var err error
		if i%2 == 0 {
			d, err = audit.SampleAction(audit.SampleActionParams{Core: audit.Core{Principal: who, Outcome: "succeeded", Resource: "account-1"}, Operation: "transfer"})
		} else {
			d, err = audit.SampleView(audit.SampleViewParams{Core: audit.Core{Principal: who, Outcome: "succeeded"}, Page: "/home"})
		}
		if err != nil {
			t.Fatal(err)
		}
		ev := d.Map()
		now := time.Now()
		ev[contract.FieldID] = contract.NewUUIDv7(now)
		ev[contract.FieldTenant] = tenant
		ev[contract.FieldSourceID] = "svc"
		ev[contract.FieldEmitterInstance] = instance
		ev[contract.FieldEmitterSeq] = first + i/2
		ev[contract.FieldEventTime] = contract.FormatTime(now)
		out = append(out, Normal(t, ev))
	}
	return out
}

// Normal passes a value through canonical JSON, so numbers and lists have the
// types a parsed event has.
func Normal(t testing.TB, ev map[string]any) map[string]any {
	t.Helper()
	raw, err := contract.Canonicalize(ev)
	if err != nil {
		t.Fatal(err)
	}
	v, err := contract.ParseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

// Contains fails the test unless s contains every one of the parts.
func Contains(t testing.TB, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Fatalf("want %q in:\n%s", p, s)
		}
	}
}

// Stamp turns a draft into a full event from the given instance and sequence
// number, as an emitter would.
func Stamp(t testing.TB, d audit.Draft, tenant, instance string, seq int) map[string]any {
	t.Helper()
	ev := d.Map()
	now := time.Now()
	ev[contract.FieldID] = contract.NewUUIDv7(now)
	ev[contract.FieldTenant] = tenant
	ev[contract.FieldSourceID] = "svc"
	ev[contract.FieldEmitterInstance] = instance
	ev[contract.FieldEmitterSeq] = seq
	ev[contract.FieldEventTime] = contract.FormatTime(now)
	return Normal(t, ev)
}

// Views builds one sample.view event per sequence number given.
func Views(t testing.TB, tenant, instance string, seqs ...int) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, seq := range seqs {
		d, err := audit.SampleView(audit.SampleViewParams{
			Core: audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "svc"}}, Outcome: "succeeded"},
			Page: fmt.Sprintf("/p/%d", seq),
		})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Stamp(t, d, tenant, instance, seq))
	}
	return out
}

// Heartbeat builds an emitter.heartbeat event.
func Heartbeat(t testing.TB, tenant, instance string, seq int, state string, last map[string]any) map[string]any {
	t.Helper()
	d, err := audit.EmitterHeartbeat(audit.EmitterHeartbeatParams{
		Core:    audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "svc"}}, Outcome: "succeeded"},
		LastSeq: last, State: state,
	})
	if err != nil {
		t.Fatal(err)
	}
	return Stamp(t, d, tenant, instance, seq)
}

// Drop builds an audit.drop event: the emitter's own account of events it
// did not hand off.
func Drop(t testing.TB, tenant, instance string, seq int, class string, first, last int64, reason string) map[string]any {
	t.Helper()
	d, err := audit.AuditDrop(audit.AuditDropParams{
		Core:            audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "svc"}}, Outcome: "failed"},
		EmitterInstance: instance, DroppedClass: class, FirstSeq: first, LastSeq: last, Count: last - first + 1, Reason: reason,
	})
	if err != nil {
		t.Fatal(err)
	}
	return Stamp(t, d, tenant, instance, seq)
}
