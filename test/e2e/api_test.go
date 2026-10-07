package e2e

import (
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// get makes one read through the API and returns the status and the body.
func (l *lab) get(token, target string) (int, string) {
	l.t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+l.api+target, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		l.t.Fatalf("the read API is not reachable: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// grantToken issues a read grant with the CLI and returns its token.
func (l *lab) grantToken(args ...string) string {
	l.t.Helper()
	out := l.ok("auditd", append([]string{"grant", "create", "--granted-by", "e2e"}, args...)...)
	for _, line := range strings.Split(out, "\n") {
		if token, ok := strings.CutPrefix(line, "token="); ok {
			return token
		}
	}
	l.t.Fatalf("no token in:\n%s", out)
	return ""
}

// waitIndexed waits until a lookup returns the wanted number of events.
func (l *lab) waitIndexed(token, target string, count int) string {
	l.t.Helper()
	var body string
	want := fmt.Sprintf(`"count":%d,`, count)
	l.waitFor(fmt.Sprintf("%d events at %s", count, target), func() bool {
		var code int
		code, body = l.get(token, target)
		return code == 200 && strings.Contains(body, want)
	})
	return body
}

// The stage 4 human test, automated: one binary, the read API, real HTTP.
func TestReadAPI(t *testing.T) {
	l := newLab(t)
	l.seed()
	l.ok("auditd", "tenant", "create", "--name", "beta")
	l.start("all")
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "10"), "accepted 10")
	l.waitSealed()

	auditor := l.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")
	// Step 1: a lookup by principal returns the events, each with its
	// source class and its place in the evidence log.
	body := l.waitIndexed(auditor, "/v1/events?class=sample.action&principal=alice@example.test", 5)
	contains(t, body, `"source_class":"observed"`, `"segment":"t/`, `"ingest_seq":`, `"leaf_hash":"`, `"watermark":{"checkpoint_seq":`)

	// Step 2: that read is itself in the tenant's log.
	body = l.waitIndexed(auditor, "/v1/events?class=audit.query&limit=1", 1)
	contains(t, body, `"query":"/v1/events?class=sample.action&principal=alice@example.test"`, `"id":"auditor@acme.example"`, `"outcome":"allowed"`)

	// Step 3: a grant stops working when it expires.
	short := l.grantToken("--tenant", "acme", "--grantee", "visitor@acme.example", "--ttl", "1500ms")
	if code, _ := l.get(short, "/v1/events?limit=1"); code != 200 {
		t.Fatalf("a fresh grant was refused: %d", code)
	}
	time.Sleep(1600 * time.Millisecond)
	code, body := l.get(short, "/v1/events?limit=1")
	if code != 403 {
		t.Fatalf("an expired grant answered %d", code)
	}
	contains(t, body, `"reason":"expired"`, "has expired")

	// Step 4: a service team's grant covers its own service only, and the
	// refusal is recorded.
	team := l.grantToken("--tenant", "acme", "--grantee", "service:sample-team", "--source", "audit-sample", "--ttl", "1h")
	code, body = l.get(team, "/v1/events?source=audit-api")
	if code != 403 {
		t.Fatalf("out of scope answered %d", code)
	}
	contains(t, body, `"reason":"out_of_scope"`)
	l.waitFor("the refusal to be recorded", func() bool {
		_, b := l.get(auditor, "/v1/events?class=audit.query&principal=sample-team")
		return strings.Contains(b, `"outcome":"denied"`)
	})
	if _, b := l.get(team, "/v1/events?limit=1000"); strings.Contains(b, `"source_id":"audit-api"`) || !strings.Contains(b, `"source_id":"audit-sample"`) {
		t.Fatal("an open query under a service grant must return that service's events only")
	}

	// Step 5: another tenant's grant sees nothing, and learns nothing.
	other := l.grantToken("--tenant", "beta", "--grantee", "auditor@beta.example", "--ttl", "1h")
	code, body = l.get(other, "/v1/events?principal=alice@example.test")
	if code != 200 || !strings.Contains(body, `"count":0,`) {
		t.Fatalf("the other tenant got %d %s", code, body)
	}

	// Step 8: staff access is visible to the tenant without asking.
	staff := l.grantToken("--tenant", "acme", "--grantee", "sre@vendor.example", "--staff", "--reason", "case 77", "--ttl", "15m")
	if code, _ := l.get(staff, "/v1/events?limit=1"); code != 200 {
		t.Fatalf("staff read answered %d", code)
	}
	body = l.waitIndexed(auditor, "/v1/events?class=audit.staff_access", 1)
	contains(t, body, `"id":"sre@vendor.example"`, `"reason":"case 77"`)

	// Step 7: the index is a view. Rebuilt, the answers are byte-identical.
	// The bound keeps the reads these queries cause out of the answers.
	_, now := l.get(auditor, "/v1/events?class=audit.staff_access")
	i := strings.Index(now, `"receipt_time":"`)
	to := url.QueryEscape(now[i+16 : i+16+strings.Index(now[i+16:], `"`)])
	queries := []string{"/v1/events?to=" + to, "/v1/events?principal=alice@example.test&to=" + to, "/v1/events?class=sample.view&limit=2&to=" + to}
	// The watermark says how far the index has read; it moves on as these
	// reads are themselves sealed, so it is compared apart from the events.
	watermark := regexp.MustCompile(`,"watermark":\{"checkpoint_seq":\d+\}`)
	var before []string
	for _, q := range queries {
		_, b := l.get(auditor, q)
		before = append(before, watermark.ReplaceAllString(b, ""))
	}
	contains(t, l.ok("auditd", "rebuild", "--tenant", "acme"), "index rebuilt")
	for n, q := range queries {
		_, b := l.get(auditor, q)
		if watermark.ReplaceAllString(b, "") != before[n] || !strings.Contains(b, `"events":[{`) || !watermark.MatchString(b) {
			t.Fatalf("%s differs after a rebuild", q)
		}
	}

	// Step 9: an export with proofs verifies with nothing but the public key.
	code, export := l.get(auditor, "/v1/export?class=sample.action")
	if code != 200 {
		t.Fatalf("export answered %d", code)
	}
	file := filepath.Join(l.dir, "export.jsonl")
	os.WriteFile(file, []byte(export), 0o644)
	keyFile := filepath.Join(l.dir, "tenant.pub")
	os.WriteFile(keyFile, []byte(l.vars["public_key"]+"\n"), 0o644)
	out := l.ok("audit-verify", "--export", file, "--public-key", keyFile)
	contains(t, out, "events       5, each proved to be in a signed checkpoint", "export verification passed")
	contains(t, l.ok("audit-verify", "--export", file), "export verification passed") // the key from the anchor
	os.WriteFile(file, []byte(strings.Replace(export, "transfer", "transfeR", 1)), 0o644)
	code, _, errOut := l.run("audit-verify", "--export", file, "--public-key", keyFile)
	if code != 1 {
		t.Fatalf("an altered export exited %d", code)
	}
	contains(t, errOut, "the event was altered", "export verification FAILED")
	l.waitIndexed(auditor, "/v1/events?class=audit.export", 1)

	// Step 6: if a read cannot be recorded, it is not served.
	evidence := filepath.Join(l.dir, "data", "evidence")
	setDirs := func(mode os.FileMode) {
		filepath.Walk(evidence, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				os.Chmod(p, mode)
			}
			return nil
		})
	}
	setDirs(0o555)
	t.Cleanup(func() { setDirs(0o755) })
	code, body = l.get(auditor, "/v1/events?class=sample.action")
	setDirs(0o755)
	if code != 503 || strings.Contains(body, "account-") {
		t.Fatalf("a read that could not be recorded answered %d: %s", code, body)
	}
	contains(t, body, `"reason":"not_recorded"`, "could not be recorded, so it was not served")
	if code, _ := l.get(auditor, "/v1/events?limit=1"); code != 200 {
		t.Fatalf("reads did not resume: %d", code)
	}

	// No grant at all.
	code, body = l.get("", "/v1/events")
	if code != 401 {
		t.Fatalf("no grant answered %d", code)
	}
	contains(t, body, `"reason":"no_grant"`)
	contains(t, l.ok("auditd", "grant", "list", "--tenant", "acme"), "auditor@acme.example", "the read grant has expired", "staff", "4 grants")
	contains(t, l.waitSealed(), "verification passed")
}

// Production shape: every role its own process, on PostgreSQL.
func TestSeparateRolesOnPostgres(t *testing.T) {
	base := os.Getenv("TRUSTGRAPH_TEST_POSTGRES")
	if base == "" {
		t.Skip("set TRUSTGRAPH_TEST_POSTGRES to run against PostgreSQL")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("tg_roles_%d", time.Now().UnixNano())
	if _, err := admin.Exec("create database " + name); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec("drop database if exists " + name + " with (force)")
	u, _ := url.Parse(base)
	u.Path = "/" + name

	l := newLab(t, "TRUSTGRAPH_DB="+u.String(), "TRUSTGRAPH_PULL_INTERVAL=200ms")
	l.seed()
	mock := l.newMock()
	l.ok("auditd", "connector", "add", "--tenant", "acme", "--name", "idp", "--kind", "idp-audit", "--url", "http://"+mock.addr+"/idp/audit")
	for _, role := range []string{"ingest", "sealer", "worker", "api", "connector"} {
		l.start(role)
	}
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "8"), "accepted 8")
	token := l.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")
	l.waitIndexed(token, "/v1/events?class=sample.action", 4)
	l.waitIndexed(token, "/v1/events?class=audit.query&limit=1", 1)
	// The connector role, on its own, pulls a third party's log.
	mock.record("idp", "identifier.assigned", "subject=u-1", "system=email", "identifier=one@acme.example")
	mock.record("idp", "grant", "grant_id=g-1", "subject=u-1", "permission=crm:read", "standing=true")
	contains(t, l.waitIndexed(token, "/v1/events?class=iam.grant", 1), `"source_class":"attested"`)
	l.waitFor("the alias", func() bool {
		_, body := l.get(token, "/v1/resolution?identifier=one@acme.example")
		return entityOf(body) != ""
	})
	contains(t, l.ok("auditd", "rebuild", "--tenant", "acme"), "index rebuilt")
	l.waitIndexed(token, "/v1/events?class=sample.view", 4)
	l.waitFor("the alias after the rebuild", func() bool {
		_, body := l.get(token, "/v1/resolution?identifier=one@acme.example")
		return entityOf(body) != ""
	})
	contains(t, l.waitSealed(), "verification passed")
}
