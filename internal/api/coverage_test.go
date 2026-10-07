package api_test

import (
	"crypto/ed25519"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/evidencepack"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

// Coverage is read like anything else: under a grant, and recorded. A pack
// is signed, kept, and comes back byte for byte.
func TestCoverageAndPacks(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		old := coverage.Config
		coverage.Config = coverage.Settings{DefaultHorizon: 10 * time.Second, SilentAfter: time.Minute, VolumeWindow: time.Minute}
		t.Cleanup(func() { coverage.Config = old })
		h := newHarness(t, d)
		h.srv.Signer = h.env.Signer
		declare := func(s coverage.Source) {
			t.Helper()
			err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
				_, err := coverage.Declare(ctx, tx, h.env.Tenant.ID, s, "tester", "test", h.clock.Now())
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		declare(coverage.Source{SourceID: "ledger", Arrives: coverage.ArrivesSDK, Emits: []string{"sample.action"}, CannotSee: []string{"cash payments"}})
		declare(coverage.Source{SourceID: "legacy-erp", Arrives: coverage.ArrivesNone, GapReason: "no_audit_interface"})
		start := h.clock.Now()
		h.env.Send(t, h.gw, []map[string]any{h.event(h.env.Tenant.ID, "ledger", "alice", "account-1", 1), h.event(h.env.Tenant.ID, "stray", "bob", "account-2", 1)})
		h.settle()
		token := h.grant(access.New{})

		code, m, body := h.get(token, "/v1/coverage")
		if code != 200 || m["manifest_version"] != float64(2) {
			t.Fatalf("%d %s", code, body)
		}
		testkit.Contains(t, body, `"source_id":"ledger"`, `"state":"reporting"`, `"cannot_see":["cash payments"]`, `"measured_delay":{`,
			`"gap_reason":"no_audit_interface"`, `"state":"gap"`, `"undeclared_sources":["stray"]`, `"gap_reasons":["no_audit_interface","not_enabled","retention_expired","out_of_scope"]`,
			`"horizon_seconds":10`, `"heard_through":"`)
		// Asked as of before anything was declared, it cites version 0.
		_, m, _ = h.get(token, "/v1/coverage?as_of="+url.QueryEscape(contract.FormatTime(start.Add(-time.Hour))))
		if m["manifest_version"] != float64(0) || len(m["sources"].([]any)) != 0 {
			t.Fatalf("coverage as of before the manifest: %v", m)
		}
		for target, want := range map[string]int{"/v1/coverage?extra=1": 400, "/v1/coverage?as_of=noon": 400} {
			if code, _, _ := h.get(token, target); code != want {
				t.Fatalf("%s: %d", target, code)
			}
		}
		if code, m, _ := h.get("", "/v1/coverage"); code != 401 || m["reason"] != "no_grant" {
			t.Fatalf("%d %v", code, m)
		}
		scoped := h.grant(access.New{Scope: access.Scope{Sources: []string{"ledger"}}, Grantee: "team"})
		if code, m, _ := h.get(scoped, "/v1/coverage"); code != 403 || m["reason"] != "out_of_scope" {
			t.Fatalf("a grant for one source read the whole tenant's coverage: %d %v", code, m)
		}

		// The attestation pack.
		h.clock.Advance(time.Minute)
		period := "from=" + url.QueryEscape(contract.FormatTime(start.Add(-time.Minute))) + "&to=" + url.QueryEscape(contract.FormatTime(start.Add(30*time.Second)))
		asOf := "&as_of=" + url.QueryEscape(contract.FormatTime(h.clock.Now()))
		code, pack, raw := h.get(token, "/v1/questions/attestation?"+period+asOf)
		if code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		id, _ := pack["pack_id"].(string)
		inner := pack["pack"].(map[string]any)
		answer := inner["answer"].(map[string]any)
		if !evidencepack.ValidID(id) || inner["tenant"] != h.env.Tenant.ID || inner["question"] != "attestation" || answer["provisional"] != false {
			t.Fatalf("pack: %s", raw)
		}
		testkit.Contains(t, raw, `"kind":"pack"`, `"signature":{"alg":"ed25519","key_id":"ed25519:`, `"system":"legacy-erp"`, `"reason":"no_audit_interface"`, `"total":2`, `"checkpoint":{`)
		// Asked again as of the same time, it is the same pack; fetched by id, the same bytes.
		_, again, rawAgain := h.get(token, "/v1/questions/attestation?"+period+asOf)
		code, _, stored := h.get(token, "/v1/packs/"+id)
		if again["pack_id"] != id || rawAgain != raw || code != 200 || stored != raw {
			t.Fatalf("the pack is not stable: %v %d", again["pack_id"], code)
		}
		key := func(string, string) (ed25519.PublicKey, error) { return h.env.Signer.PublicKey(ctx, h.env.Tenant.ID) }
		if _, err := evidencepack.Verify([]byte(stored), key); err != nil {
			t.Fatal(err)
		}
		// A pack for a period ending now is provisional, and says so.
		code, _, raw = h.get(token, "/v1/questions/attestation?from="+url.QueryEscape(contract.FormatTime(start))+"&to="+url.QueryEscape(contract.FormatTime(h.clock.Now())))
		if code != 200 || !strings.Contains(raw, `"provisional":true`) || !strings.Contains(raw, `"source_id":"ledger"`) {
			t.Fatalf("%d %s", code, raw)
		}
		// Every one of these was a recorded read, with the question named.
		var asked int
		for _, ev := range h.recorded("audit.query") {
			if q, _ := ev[contract.FieldExtension].(map[string]any)["question"].(string); q == "attestation" {
				asked++
			}
		}
		if asked != 3 {
			t.Fatalf("%d attestation requests recorded, want 3", asked)
		}

		// What is refused.
		for target, want := range map[string]int{
			"/v1/packs/pack_0000":                          404,
			"/v1/packs/pack_" + strings.Repeat("0", 32):    404,
			"/v1/packs/" + id + "?x=1":                     400,
			"/v1/questions/attestation":                    400,
			"/v1/questions/attestation?from=a&to=b":        400,
			"/v1/questions/attestation?" + period + "&x=1": 400,
		} {
			if code, _, body := h.get(token, target); code != want {
				t.Fatalf("%s: %d, want %d: %s", target, code, want, body)
			}
		}
		// Another tenant cannot fetch the pack.
		other := h.env.AddTenant(t, "other")
		otherToken := h.grant(access.New{Tenant: other.ID})
		if code, _, _ := h.get(otherToken, "/v1/packs/"+id); code != 404 {
			t.Fatalf("another tenant fetched the pack: %d", code)
		}
		// With no key to sign with, no pack is made; other reads still work.
		h.srv.Signer = nil
		if code, m, _ := h.get(token, "/v1/questions/attestation?"+period); code != 503 || m["reason"] != "unavailable" {
			t.Fatalf("%d %v", code, m)
		}
		if code, _, _ := h.get(token, "/v1/coverage"); code != 200 {
			t.Fatal(code)
		}
		if r := h.env.Verify(t); !r.OK() {
			t.Fatalf("verification: %v", r.Problems)
		}
	})
}
