package control_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

func TestControlPlane(t *testing.T) {
	ctx := context.Background()
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		acme, err := control.CreateTenant(ctx, d, "acme")
		if err != nil || !contract.IsUUID(acme.ID) {
			t.Fatalf("%+v %v", acme, err)
		}
		if _, err := control.CreateTenant(ctx, d, "acme"); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("duplicate name: %v", err)
		}
		for _, bad := range []string{"", "Acme", "has space", "-lead", strings.Repeat("a", 64)} {
			if _, err := control.CreateTenant(ctx, d, bad); err == nil {
				t.Errorf("tenant name %q accepted", bad)
			}
		}
		beta, _ := control.CreateTenant(ctx, d, "beta")
		tenants, err := control.Tenants(ctx, d)
		if err != nil || len(tenants) != 2 || tenants[0].Name != "acme" || tenants[1].Name != "beta" {
			t.Fatalf("%v %v", tenants, err)
		}
		for _, key := range []string{acme.ID, "acme"} {
			if got, err := control.FindTenant(ctx, d, key); err != nil || got != acme {
				t.Fatalf("find %q: %+v %v", key, got, err)
			}
		}
		if _, err := control.FindTenant(ctx, d, "nobody"); !errors.Is(err, control.ErrNotFound) {
			t.Fatal(err)
		}

		e1, token1, err := control.CreateEmitter(ctx, d, acme.ID, "collector-1", "")
		if err != nil || !strings.HasPrefix(token1, "tge_") || len(token1) != 68 {
			t.Fatalf("%+v %q %v", e1, token1, err)
		}
		if e1.TokenHash != control.HashToken(token1) || strings.Contains(e1.TokenHash, token1) {
			t.Fatal("the stored hash must be of the token and must not hold it")
		}
		_, token2, _ := control.CreateEmitter(ctx, d, beta.ID, "collector-1", "")
		if token1 == token2 {
			t.Fatal("tokens repeat")
		}
		if _, _, err := control.CreateEmitter(ctx, d, "0199be00-0000-7000-8000-000000000000", "x", ""); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("emitter for an unknown tenant: %v", err)
		}
		if _, _, err := control.CreateEmitter(ctx, d, acme.ID, "Bad Name", ""); err == nil {
			t.Fatal("bad emitter name accepted")
		}

		list, err := control.Emitters(ctx, d)
		if err != nil || len(list) != 2 {
			t.Fatalf("%v %v", list, err)
		}
		if err := control.RevokeEmitter(ctx, d, e1.ID); err != nil {
			t.Fatal(err)
		}
		list, _ = control.Emitters(ctx, d)
		if len(list) != 1 || list[0].Tenant != beta.ID {
			t.Fatalf("revoked emitter still listed: %v", list)
		}
		for _, id := range []string{e1.ID, "no-such-emitter"} {
			if err := control.RevokeEmitter(ctx, d, id); !errors.Is(err, control.ErrNotFound) {
				t.Fatalf("revoking %s again: %v", id, err)
			}
		}
	})
}
