package access_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

var ctx = context.Background()

func TestGrantLifecycle(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		tenant, _ := control.CreateTenant(ctx, d, "acme")
		now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
		good := access.New{Tenant: tenant.ID, Grantee: "auditor@example.com", Kind: access.KindRead, TTL: time.Hour, GrantedBy: "admin",
			Scope: access.Scope{Sources: []string{"crm"}, From: "2026-10-01T00:00:00Z", To: "2026-11-01T00:00:00Z"}}

		g, token, err := access.Create(ctx, d, good, now)
		if err != nil || !strings.HasPrefix(token, "tgr_") || len(token) != 68 {
			t.Fatalf("%+v %q %v", g, token, err)
		}
		found, err := access.Lookup(ctx, d, token)
		if err != nil || found.ID != g.ID || found.Tenant != tenant.ID || found.Grantee != "auditor@example.com" ||
			len(found.Scope.Sources) != 1 || found.Scope.From != "2026-10-01T00:00:00Z" || found.GrantedBy != "admin" {
			t.Fatalf("%+v %v", found, err)
		}
		if _, err := access.Lookup(ctx, d, "tgr_wrong"); !errors.Is(err, access.ErrUnknown) {
			t.Fatal(err)
		}

		// It works from the moment it is given until it expires, and not after.
		for at, want := range map[time.Duration]error{
			0: nil, 59 * time.Minute: nil, time.Hour: access.ErrExpired, 48 * time.Hour: access.ErrExpired, -time.Second: access.ErrNotYet,
		} {
			if err := found.Check(now.Add(at)); !errors.Is(err, want) {
				t.Errorf("at %v: %v, want %v", at, err, want)
			}
		}
		// A grant can start later.
		later := good
		later.NotBefore = now.Add(time.Hour)
		lg, _, _ := access.Create(ctx, d, later, now)
		if err := lg.Check(now); !errors.Is(err, access.ErrNotYet) {
			t.Fatal(err)
		}
		if err := lg.Check(now.Add(90 * time.Minute)); err != nil {
			t.Fatal(err)
		}

		if err := access.Revoke(ctx, d, g.ID, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		found, _ = access.Lookup(ctx, d, token)
		if err := found.Check(now.Add(2 * time.Minute)); !errors.Is(err, access.ErrRevoked) {
			t.Fatal(err)
		}
		for _, id := range []string{g.ID, "nope"} {
			if err := access.Revoke(ctx, d, id, now); !errors.Is(err, control.ErrNotFound) {
				t.Fatalf("revoking %s again: %v", id, err)
			}
		}
		list, err := access.List(ctx, d, tenant.ID)
		if err != nil || len(list) != 2 {
			t.Fatalf("%v %v", list, err)
		}

		// There is no standing access, and no anonymous or unexplained grant.
		bad := map[string]func(n *access.New){
			"no time limit":            func(n *access.New) { n.TTL = 0 },
			"too long":                 func(n *access.New) { n.TTL = access.MaxTTL + time.Second },
			"no grantee":               func(n *access.New) { n.Grantee = "" },
			"no granter":               func(n *access.New) { n.GrantedBy = "" },
			"unknown kind":             func(n *access.New) { n.Kind = "root" },
			"staff without a reason":   func(n *access.New) { n.Kind = access.KindStaff },
			"bad scope time":           func(n *access.New) { n.Scope.From = "yesterday" },
			"period ends before start": func(n *access.New) { n.Scope.From, n.Scope.To = n.Scope.To, n.Scope.From },
			"unknown tenant":           func(n *access.New) { n.Tenant = "0199be00-0000-7000-8000-000000000000" },
		}
		for name, change := range bad {
			n := good
			change(&n)
			if _, _, err := access.Create(ctx, d, n, now); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		if _, _, err := access.Create(ctx, d, access.New{Tenant: tenant.ID, Grantee: "sre@vendor", Kind: access.KindStaff, TTL: time.Hour, GrantedBy: "oncall", Reason: "incident 42"}, now); err != nil {
			t.Fatal(err)
		}
	})
}

func TestScopeNarrowing(t *testing.T) {
	scope := access.Scope{Sources: []string{"crm", "billing"}, Classes: []string{"sample.action"}, From: "2026-10-01T00:00:00Z", To: "2026-11-01T00:00:00Z"}
	open := access.Scope{}

	// An open query is cut down to the scope.
	n, err := scope.Narrow(access.Query{Principal: "alice"})
	if err != nil || len(n.Sources) != 2 || len(n.Classes) != 1 || n.From != scope.From || n.To != scope.To || n.Principal != "alice" {
		t.Fatalf("%+v %v", n, err)
	}
	// A query inside the scope is kept as asked.
	n, err = scope.Narrow(access.Query{Source: "crm", Class: "sample.action", From: "2026-10-05T00:00:00Z", To: "2026-10-06T00:00:00Z"})
	if err != nil || n.Source != "crm" || n.Sources != nil || n.Classes != nil || n.From != "2026-10-05T00:00:00Z" {
		t.Fatalf("%+v %v", n, err)
	}
	// Asking for anything outside is refused, not silently narrowed.
	for name, q := range map[string]access.Query{
		"another source":      {Source: "hr"},
		"another class":       {Class: "sample.view"},
		"starts too early":    {From: "2026-09-30T23:59:59Z"},
		"ends too late":       {To: "2026-11-01T00:00:00.000000001Z"},
		"fraction past bound": {To: "2026-11-01T00:00:00.5Z"},
	} {
		if _, err := scope.Narrow(q); !errors.Is(err, access.ErrScope) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A time that is not a time is a bad request, not a scope matter.
	if _, err := scope.Narrow(access.Query{From: "last week"}); err == nil || errors.Is(err, access.ErrScope) {
		t.Fatalf("%v", err)
	}
	// With no limits, anything goes and nothing is added.
	n, err = open.Narrow(access.Query{Source: "hr", Class: "x.y", From: "2020-01-01T00:00:00Z"})
	if err != nil || n.Source != "hr" || n.Sources != nil || n.To != "" {
		t.Fatalf("%+v %v", n, err)
	}
	if m := scope.Map(); len(m) != 4 || len(open.Map()) != 0 {
		t.Fatalf("%v", m)
	}
}
