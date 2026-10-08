package ui_test

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/api"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/ui"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

var ctx = context.Background()

type harness struct {
	t       *testing.T
	env     *testkit.Env
	clock   *testkit.Clock
	gw      *ingest.Server
	sealer  *seal.Sealer
	store   *testkit.FailingStore
	handler http.Handler
}

func newHarness(t *testing.T, d *db.DB) *harness {
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	h := &harness{t: t, env: env, clock: clock, gw: env.Ingest(t, clock), sealer: env.Sealer(clock)}
	h.store = &testkit.FailingStore{Store: env.Evidence}
	srv := &api.Server{
		DB: d, Evidence: env.Evidence, Log: testkit.Log(), Now: clock.Now, Registry: testkit.Registry(t),
		Recorder: &ingest.Local{Registry: testkit.Registry(t), Store: h.store, SourceID: "audit-api", Instance: "api-test", Now: clock.Now},
	}
	console := &ui.Console{API: srv, DB: d, Registry: testkit.Registry(t), Now: clock.Now,
		PublicKey: func(ctx context.Context, tenant string) (ed25519.PublicKey, error) {
			return env.Signer.PublicKey(ctx, tenant)
		}}
	h.handler = console.Handler()
	return h
}

func (h *harness) settle() {
	h.t.Helper()
	h.env.Seal(h.t, h.sealer, h.clock)
	h.env.Index(h.t)
}

func (h *harness) key(n access.New) string {
	h.t.Helper()
	if n.Tenant == "" {
		n.Tenant = h.env.Tenant.ID
	}
	if n.Kind == "" {
		n.Kind = access.KindRead
	}
	if n.TTL == 0 {
		n.TTL = time.Hour
	}
	if n.Grantee == "" {
		n.Grantee = "auditor@acme.example"
	}
	n.GrantedBy = "admin"
	_, token, err := access.Create(ctx, h.env.DB, n, h.clock.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

// do sends a request as a browser signed in with a key would.
func (h *harness) do(method, target, key string, form url.Values, headers ...string) (int, string, http.Header) {
	h.t.Helper()
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if key != "" {
		r.AddCookie(&http.Cookie{Name: "tg_console", Value: key})
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, r)
	return rec.Code, rec.Body.String(), rec.Header()
}

func (h *harness) queries() []string {
	h.t.Helper()
	h.settle()
	var out []string
	h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select body from events_idx where tenant_id = ? and class = 'audit.query' order by ingest_seq`, h.env.Tenant.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var body string
			rows.Scan(&body)
			out = append(out, body)
		}
		return rows.Err()
	})
	return out
}

// Signing in: a key is checked, kept in a cookie the page cannot read, and
// never put in an address.
func TestSignIn(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	if code, _, hd := h.do("GET", "/console/", "", nil); code != 303 || hd.Get("Location") != "/console/signin" {
		t.Fatalf("with no key: %d %s", code, hd.Get("Location"))
	}
	code, page, _ := h.do("GET", "/console/signin", "", nil)
	if code != 200 || !strings.Contains(page, "Access key") || !strings.Contains(page, `type="password"`) {
		t.Fatalf("%d %s", code, page)
	}
	good := h.key(access.New{})
	code, _, hd := h.do("POST", "/console/signin", "", url.Values{"key": {good}})
	cookie := hd.Get("Set-Cookie")
	if code != 303 || hd.Get("Location") != "/console/" || !strings.Contains(cookie, "tg_console="+good) ||
		!strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=Strict") || !strings.Contains(cookie, "Path=/console") {
		t.Fatalf("sign in: %d %q %q", code, hd.Get("Location"), cookie)
	}
	// What cannot sign in, and what the person is told.
	scoped := h.key(access.New{Scope: access.Scope{Sources: []string{"ledger"}}})
	short := h.key(access.New{TTL: time.Minute})
	h.clock.Advance(2 * time.Minute)
	for key, want := range map[string]string{
		"tgr_wrong": "not+known", "": "not+known", scoped: "only+part", short: "run+out",
	} {
		code, _, hd := h.do("POST", "/console/signin", "", url.Values{"key": {key}})
		if code != 303 || !strings.Contains(hd.Get("Location"), want) || hd.Get("Set-Cookie") != "" {
			t.Fatalf("key %q: %d %q", key, code, hd.Get("Location"))
		}
	}
	// A key that runs out while signed in sends the person back to sign in.
	if code, _, hd := h.do("GET", "/console/", short, nil); code != 303 || !strings.Contains(hd.Get("Location"), "run+out") {
		t.Fatalf("expired session: %d %q", code, hd.Get("Location"))
	}
	// A form posted from another site is refused.
	if code, _, _ := h.do("POST", "/console/signin", "", url.Values{"key": {good}}, "Origin", "https://evil.example"); code != 403 {
		t.Fatalf("cross-site sign-in: %d", code)
	}
	if code, _, hd := h.do("POST", "/console/signout", good, url.Values{}); code != 303 || !strings.Contains(hd.Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("sign out: %d %q", code, hd.Get("Set-Cookie"))
	}
}

// The first page for an organisation with no records says how to get some.
func TestFirstRun(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	code, page, _ := h.do("GET", "/console/", h.key(access.New{}), nil)
	if code != 200 {
		t.Fatalf("%d %s", code, page)
	}
	testkit.Contains(t, page, "No traces yet for acme", "Connect your sign-in provider", h.env.Tenant.ID, "Ask an administrator")
}

// Traces by service, and one trace in plain words.
func TestTracesAndTraceDetail(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		ok := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-ok", 1, false)
		denied := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-no", 1, true)
		h.env.Send(t, h.gw, ok.All())
		h.env.Send(t, h.gw, denied.All()[1:])
		note := "wire 99-1234"
		d1, err := audit.SampleAction(audit.SampleActionParams{Core: audit.Core{Principal: []audit.Principal{{Kind: "human", ID: "bob"}}, Outcome: "failed", Resource: "account-9"}, Operation: "transfer", Note: &note})
		if err != nil {
			t.Fatal(err)
		}
		loose := testkit.Stamp(t, d1, h.env.Tenant.ID, "ledger-1", 1)
		loose[contract.FieldSourceID] = "ledger"
		pub, _, err := redact.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := redact.Event(loose, []string{"note"}, pub); err != nil {
			t.Fatal(err)
		}
		sealed := loose[contract.FieldExtension].(map[string]any)["note"].(map[string]any)["ct"].(string)
		h.env.Send(t, h.gw, []map[string]any{loose})
		h.settle()
		err = d.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
			for _, src := range []coverage.Source{
				{SourceID: "agent-runtime", Arrives: coverage.ArrivesSDK, CannotSee: []string{"what a tool did inside the system it called"}},
				{SourceID: "legacy-erp", Arrives: coverage.ArrivesNone, GapReason: "no_audit_interface"},
			} {
				if _, err := coverage.Declare(ctx, tx, h.env.Tenant.ID, src, "tester", "test", h.clock.Now()); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		key := h.key(access.New{TTL: 24 * time.Hour})
		h.clock.Advance(time.Hour)

		code, page, hd := h.do("GET", "/console/", key, nil)
		if code != 200 {
			t.Fatalf("%d %s", code, page)
		}
		// The sources, named as a person would name them.
		testkit.Contains(t, page, "<b>agent-runtime</b>", "AI agent", "<b>ledger</b>", "Service", "<b>legacy-erp</b>", "Not recorded",
			"this system has no audit log that can be read", "cannot see: what a tool did inside the system it called", "signed in as auditor@acme.example")
		// Two traces for the agent runtime: one that went through and one that was denied.
		testkit.Contains(t, page, "alice@example.test", "Used crm.update on salesforce", `<span class="tag Allowed">Allowed</span>`,
			"Denied by policy “tool-allowlist”", `<span class="tag Denied">Denied</span>`, "2 traces")
		if strings.Contains(page, "emitter.heartbeat") || strings.Contains(page, `"class"`) {
			t.Fatal("the traces page shows raw records")
		}
		if !strings.Contains(hd.Get("Content-Security-Policy"), "default-src 'none'") || hd.Get("Cache-Control") != "no-store" {
			t.Fatalf("page headers: %v", hd)
		}
		// Filters.
		_, page, _ = h.do("GET", "/console/?service=agent-runtime&result=Denied", key, nil)
		if !strings.Contains(page, "1 trace ·") || strings.Contains(page, `tag Allowed`) {
			t.Fatal("the result filter did not narrow the list")
		}
		_, page, _ = h.do("GET", "/console/?service=agent-runtime&q=nobody-by-that-name", key, nil)
		testkit.Contains(t, page, "Nothing in this period matches")
		_, page, _ = h.do("GET", "/console/?service=ledger", key, nil)
		testkit.Contains(t, page, "bob", `<span class="tag Failed">Failed</span>`)

		// One trace, step by step.
		call := testkit.ID(ok.Calls[0])
		code, page, _ = h.do("GET", "/console/trace?event="+call, key, nil)
		if code != 200 {
			t.Fatalf("%d %s", code, page)
		}
		testkit.Contains(t, page, "Records match the signed log", "Agent crm-helper was registered", "Approved: update-crm", "Started task",
			"Allowed by policy", "Used crm.update on salesforce", "crm.update returned: succeeded", "Linked for certain",
			"on behalf of alice@example.test", "Recorded by agent-runtime", "Show the raw records for technical review")
		// The call went to a system the manifest does not list: the gap is a step, with a reason.
		testkit.Contains(t, page, `class="step gap"`, "What happened in salesforce", "this system is not connected", `class="link none"`)
		if code, page, _ := h.do("GET", "/console/trace?event=nothing", key, nil); code != 404 || !strings.Contains(page, "Trace not found") {
			t.Fatalf("an unknown trace: %d", code)
		}
		// A hidden field is shown as hidden, never as ciphertext, outside the raw view.
		_, page, _ = h.do("GET", "/console/trace?event="+testkit.ID(loose), key, nil)
		before, _, _ := strings.Cut(page, "<details")
		if strings.Contains(before, sealed) || strings.Contains(page, "99-1234") || !strings.Contains(page, "Records match the signed log") {
			t.Fatal("a hidden field leaked onto the page")
		}

		// Every page view is a recorded read, and the key is in none of them.
		logged := h.queries()
		views := 0
		for _, body := range logged {
			if strings.Contains(body, "/console/") {
				views++
			}
			if strings.Contains(body, key) {
				t.Fatal("the access key was written to the log")
			}
		}
		if views != 7 {
			t.Fatalf("%d console views recorded, want 7", views)
		}
		// If the view cannot be recorded, nothing is shown.
		h.store.FailNext(1)
		code, page, _ = h.do("GET", "/console/", key, nil)
		if code != 503 || !strings.Contains(page, "could not be recorded") || strings.Contains(page, "crm.update") {
			t.Fatalf("an unrecorded view was served: %d", code)
		}
		// Another organisation's key sees none of this.
		other := h.env.AddTenant(t, "other")
		_, page, _ = h.do("GET", "/console/trace?event="+call, h.key(access.New{Tenant: other.ID}), nil)
		if !strings.Contains(page, "Trace not found") {
			t.Fatal("another organisation's key opened this trace")
		}
		// A record changed in the index no longer matches the signed log, and the page says so.
		if err := d.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
			_, err := tx.Exec(ctx, `update events_idx set body = replace(body, 'crm.update', 'crm.delete') where tenant_id = ? and id = ?`, h.env.Tenant.ID, call)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		_, page, _ = h.do("GET", "/console/trace?event="+call, key, nil)
		if strings.Contains(page, "Records match the signed log") {
			t.Fatal("a changed record still shows as matching the signed log")
		}
	})
}

// Settings: anyone signed in may look; only an administrator may change.
func TestSettings(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		h.env.Send(t, h.gw, testkit.Events(t, h.env.Tenant.ID, "svc-1", 1, 2))
		h.settle()
		viewer := h.key(access.New{})
		admin := h.key(access.New{Kind: access.KindOperator, Grantee: "ops@acme.example", Reason: "runs the console"})

		code, page, _ := h.do("GET", "/console/settings", viewer, nil)
		if code != 200 || strings.Contains(page, "<form method=\"post\" action=\"/console/settings") {
			t.Fatalf("a viewer was offered changes: %d", code)
		}
		testkit.Contains(t, page, "Changing them needs an administrator", "How long to keep records", "Never sampled, never removed",
			"auditor@acme.example", "Viewer", "ops@acme.example", "Administrator", "customer_email", "in order.placed", "needs one person")
		for _, target := range []string{"/console/settings/retention", "/console/settings/people", "/console/settings/revoke", "/console/settings/connect"} {
			if code, page, _ := h.do("POST", target, viewer, url.Values{"class": {"execution"}, "keep": {"30"}}); code != 403 || !strings.Contains(page, "administrator") {
				t.Fatalf("a viewer changed %s: %d", target, code)
			}
			if code, _, _ := h.do("POST", target, admin, url.Values{}, "Sec-Fetch-Site", "cross-site"); code != 403 {
				t.Fatalf("a cross-site post to %s: %d", target, code)
			}
		}

		// Retention.
		code, page, _ = h.do("POST", "/console/settings/retention", admin, url.Values{"class": {"execution"}, "keep": {"90"}})
		if code != 200 || !strings.Contains(page, "Saved: keep for 90 days") || !strings.Contains(page, "Set by ops@acme.example") {
			t.Fatalf("%d %s", code, page)
		}
		if _, page, _ := h.do("POST", "/console/settings/retention", admin, url.Values{"class": {"control"}, "keep": {"30"}}); !strings.Contains(page, "kept whole") {
			t.Fatal("the control class was given a retention rule")
		}

		// Add a person: the key is shown once, works, and is a viewer's key.
		code, page, _ = h.do("POST", "/console/settings/people", admin, url.Values{"who": {"jo@acme.example"}, "days": {"7"}})
		m := regexp.MustCompile(`<div class="key">(tgr_[0-9a-f]+)</div>`).FindStringSubmatch(page)
		if code != 200 || m == nil {
			t.Fatalf("no key shown: %d", code)
		}
		if code, page, _ := h.do("GET", "/console/settings", m[1], nil); code != 200 || !strings.Contains(page, "signed in as jo@acme.example") || strings.Contains(page, "Create access key") {
			t.Fatalf("the new key: %d", code)
		}
		if _, page, _ := h.do("GET", "/console/settings", admin, nil); strings.Contains(page, m[1]) {
			t.Fatal("the key was shown a second time")
		}
		if _, page, _ := h.do("POST", "/console/settings/people", admin, url.Values{"who": {"x"}, "days": {"400"}}); !strings.Contains(page, "between 1 and 90 days") {
			t.Fatal("access for longer than the limit was given")
		}
		// Remove them again.
		var id string
		grants, _ := access.List(ctx, d, h.env.Tenant.ID)
		for _, g := range grants {
			if g.Grantee == "jo@acme.example" {
				id = g.ID
			}
		}
		if _, page, _ := h.do("POST", "/console/settings/revoke", admin, url.Values{"id": {id}}); !strings.Contains(page, "Access removed for jo@acme.example") {
			t.Fatalf("revoke: %s", page)
		}
		if code, _, hd := h.do("GET", "/console/", m[1], nil); code != 303 || !strings.Contains(hd.Get("Location"), "withdrawn") {
			t.Fatalf("a removed key still works: %d", code)
		}
		// An administrator cannot remove another organisation's key, or their own.
		other := h.env.AddTenant(t, "other")
		h.key(access.New{Tenant: other.ID, Grantee: "them@other.example"})
		others, _ := access.List(ctx, d, other.ID)
		if _, page, _ := h.do("POST", "/console/settings/revoke", admin, url.Values{"id": {others[0].ID}}); !strings.Contains(page, "was not found") {
			t.Fatal("an administrator removed another organisation's key")
		}

		// Connect an app.
		code, page, _ = h.do("POST", "/console/settings/connect", admin, url.Values{"kind": {"idp-audit"}, "name": {"okta"}, "url": {"https://idp.example/audit"}, "token": {"s3cret"}})
		if code != 200 || !strings.Contains(page, "Connected okta") || !strings.Contains(page, "<b>okta</b>") || strings.Contains(page, "s3cret") {
			t.Fatalf("connect: %d", code)
		}
		for _, bad := range []url.Values{
			{"kind": {"idp-audit"}, "name": {"okta"}, "url": {"https://idp.example/audit"}},
			{"kind": {"idp-audit"}, "name": {"two"}, "url": {"ftp://idp.example"}},
			{"kind": {"carrier-pigeon"}, "name": {"two"}, "url": {"https://idp.example"}},
		} {
			if _, page, _ := h.do("POST", "/console/settings/connect", admin, bad); !strings.Contains(page, `class="error"`) {
				t.Fatalf("a bad connection was accepted: %v", bad)
			}
		}
	})
}
