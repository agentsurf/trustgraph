package ingest_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/otlpjson"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

var ctx = context.Background()

// stored returns every event in the tenant's evidence log, by segment.
func stored(t *testing.T, env *testkit.Env, tenant string) (keys []string, events []map[string]any) {
	t.Helper()
	keys, err := env.Evidence.List(ctx, segment.Prefix(tenant))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		data, err := env.Evidence.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := segment.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			v, err := contract.ParseJSON(line)
			if err != nil {
				t.Fatal(err)
			}
			canon, _ := contract.Canonicalize(v)
			if !bytes.Equal(canon, line) {
				t.Fatalf("stored line is not canonical JSON: %s", line)
			}
			events = append(events, v.(map[string]any))
		}
	}
	return keys, events
}

func TestAcceptedEventsAreStoredAndStamped(t *testing.T) {
	env := testkit.NewEnv(t, testkit.SQLite(t))
	clock := testkit.NewClock()
	srv := env.Ingest(t, clock)
	tenant := env.Tenant.ID
	sent := testkit.Events(t, tenant, "pod-1", 1, 6)

	if ps := env.Send(t, srv, sent); ps.GetRejectedLogRecords() != 0 {
		t.Fatalf("rejected: %v", ps)
	}
	keys, events := stored(t, env, tenant)
	if len(keys) != 2 || len(events) != 6 {
		t.Fatalf("%d segments, %d events", len(keys), len(events))
	}
	// One segment per retention class, so retention can remove whole files.
	if !strings.Contains(keys[0], "/seg/control/") || !strings.Contains(keys[1], "/seg/execution/") {
		t.Fatalf("%v", keys)
	}
	byID := map[string]map[string]any{}
	for _, ev := range sent {
		byID[ev[contract.FieldID].(string)] = ev
	}
	for _, ev := range events {
		orig := byID[ev[contract.FieldID].(string)]
		if orig == nil {
			t.Fatalf("stored an event that was not sent: %v", ev)
		}
		wantRC, wantFC := "control", true
		if ev[contract.FieldClass] == "sample.view" {
			wantRC, wantFC = "execution", false
		}
		if ev[contract.FieldSourceClass] != "observed" || ev[contract.FieldRetentionClass] != wantRC || ev[contract.FieldFailClosed] != wantFC {
			t.Fatalf("stamps wrong: %v", ev)
		}
		if !contract.IsTimestamp(ev[contract.FieldReceiptTime].(string)) {
			t.Fatalf("receipt_time %v", ev[contract.FieldReceiptTime])
		}
		// Apart from the stamps, the event is what the source wrote.
		for _, f := range contract.IngestFields {
			delete(ev, f)
		}
		a, _ := contract.Canonicalize(ev)
		b, _ := contract.Canonicalize(orig)
		if !bytes.Equal(a, b) {
			t.Fatalf("event changed in storage\n was %s\n now %s", b, a)
		}
	}
}

func TestRefusals(t *testing.T) {
	env := testkit.NewEnv(t, testkit.SQLite(t))
	clock := testkit.NewClock()
	srv := env.Ingest(t, clock)
	tenant := env.Tenant.ID
	other := env.AddTenant(t, "beta")

	batch := testkit.Events(t, tenant, "pod-1", 1, 8)
	batch[1][contract.FieldClass] = "made.up.thing"                      // unregistered
	batch[2][contract.FieldClassVersion] = float64(9)                    // unknown version
	batch[3][contract.FieldExtension].(map[string]any)["surprise"] = "x" // extension only
	batch[4][contract.FieldOutcome] = "ok"                               // core
	batch[5][contract.FieldTenant] = other.ID                            // another tenant
	delete(batch[6], contract.FieldEmitterSeq)                           // no usable sequence
	batch[7][contract.FieldSourceClass] = "observed"                     // maps to no attribute, so it is dropped on the wire

	ps := env.Send(t, srv, batch)
	if ps.GetRejectedLogRecords() != 6 {
		t.Fatalf("rejected %d: %s", ps.GetRejectedLogRecords(), ps.GetErrorMessage())
	}
	testkit.Contains(t, ps.GetErrorMessage(), "unregistered_class", `"made.up.thing" is not a registered class`, "unknown_version")

	_, events := stored(t, env, tenant)
	var refusals []map[string]any
	accepted := 0
	for _, ev := range events {
		if ev[contract.FieldClass] == "audit.refusal" {
			refusals = append(refusals, ev)
		} else {
			accepted++
		}
	}
	if accepted != 2 || len(refusals) != 6 {
		t.Fatalf("%d accepted, %d refusal records", accepted, len(refusals))
	}
	if _, others := stored(t, env, other.ID); len(others) != 0 {
		t.Fatal("an event for another tenant was written to that tenant's log")
	}

	want := []struct {
		reason, class string
		hasSeq        bool
	}{
		{"unregistered_class", "made.up.thing", true},
		{"unknown_version", "sample.action", true},
		{"invalid_extension", "sample.view", true},
		{"invalid_core", "sample.action", true},
		{"wrong_tenant", "sample.view", true},
		{"invalid_core", "sample.action", false},
	}
	reg := testkit.Registry(t)
	for i, r := range refusals {
		ext := r[contract.FieldExtension].(map[string]any)
		if ext["reason"] != want[i].reason || ext["refused_class"] != want[i].class {
			t.Errorf("refusal %d: %v, want %+v", i, ext, want[i])
		}
		// The record explains the hole: emitter, sequence number and reason.
		if ext["emitter_instance"] != "pod-1" {
			t.Errorf("refusal %d names emitter %v", i, ext["emitter_instance"])
		}
		if _, ok := ext["refused_seq"]; ok != want[i].hasSeq {
			t.Errorf("refusal %d: refused_seq present = %v", i, ok)
		}
		if ext["refused_id"] != batch[i+1][contract.FieldID] || ext["detail"] == "" {
			t.Errorf("refusal %d: id or detail missing: %v", i, ext)
		}
		// The refusal is itself a valid classed event with its own sequence.
		if r[contract.FieldEmitterSeq] != float64(i+1) || r[contract.FieldSourceID] != ingest.SourceID || r[contract.FieldTenant] != tenant {
			t.Errorf("refusal %d core: %v", i, r)
		}
		for _, f := range contract.IngestFields {
			delete(r, f)
		}
		if probs := contract.ValidateEmitted(r, reg); len(probs) > 0 {
			t.Errorf("refusal %d does not fit the contract: %v", i, probs)
		}
	}
}

// A record that cannot even be mapped, or that names no class, is refused and
// recorded like any other.
func TestUnmappableRecords(t *testing.T) {
	env := testkit.NewEnv(t, testkit.SQLite(t))
	srv := env.Ingest(t, testkit.NewClock())
	req, _ := ingest.EncodeRequest(testkit.Events(t, env.Tenant.ID, "pod-1", 1, 2))
	recs := req.ResourceLogs
	recs[0].ScopeLogs[0].LogRecords[0].Attributes[0].Key = "http.method" // not in the contract
	recs[1].ScopeLogs[0].LogRecords[0].EventName = ""
	body, _ := proto.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/x-protobuf")
	r.Header.Set("Authorization", "Bearer "+env.Token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	var resp collogspb.ExportLogsServiceResponse
	proto.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != 200 || resp.GetPartialSuccess().GetRejectedLogRecords() != 2 {
		t.Fatalf("%d %v", rec.Code, resp.GetPartialSuccess())
	}
	_, events := stored(t, env, env.Tenant.ID)
	if len(events) != 2 {
		t.Fatalf("%d records", len(events))
	}
	classesSeen := []any{events[0][contract.FieldExtension].(map[string]any)["refused_class"], events[1][contract.FieldExtension].(map[string]any)["refused_class"]}
	if classesSeen[0] != "sample.action" || classesSeen[1] != "(none)" {
		t.Fatalf("%v", classesSeen)
	}
}

func post(srv *ingest.Server, token, contentType string, body []byte, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	return rec
}

func TestHTTP(t *testing.T) {
	env := testkit.NewEnv(t, testkit.SQLite(t))
	srv := env.Ingest(t, testkit.NewClock())
	tenant := env.Tenant.ID
	req, _ := ingest.EncodeRequest(testkit.Events(t, tenant, "pod-1", 1, 2))
	pb, _ := proto.Marshal(req)
	js, _ := otlpjson.EncodeRequest(req)
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write(pb)
	zw.Close()

	segments := func() int { keys, _ := stored(t, env, tenant); return len(keys) }

	// Nothing is stored for a request that is not authenticated or readable.
	refused := []struct {
		name   string
		rec    *httptest.ResponseRecorder
		status int
	}{
		{"no credential", post(srv, "", "application/x-protobuf", pb, nil), 401},
		{"unknown credential", post(srv, "tge_wrong", "application/x-protobuf", pb, nil), 401},
		{"basic auth", post(srv, "", "application/x-protobuf", pb, map[string]string{"Authorization": "Basic " + env.Token}), 401},
		{"no content type", post(srv, env.Token, "", pb, nil), 415},
		{"wrong content type", post(srv, env.Token, "text/plain", pb, nil), 415},
		{"not protobuf", post(srv, env.Token, "application/x-protobuf", []byte("\xff\xff\xff"), nil), 400},
		{"not json", post(srv, env.Token, "application/json", []byte("{"), nil), 400},
		{"not gzip", post(srv, env.Token, "application/x-protobuf", pb, map[string]string{"Content-Encoding": "gzip"}), 400},
	}
	for _, c := range refused {
		if c.rec.Code != c.status {
			t.Errorf("%s: status %d, want %d", c.name, c.rec.Code, c.status)
		}
	}
	if post(srv, "", "application/x-protobuf", pb, nil).Header().Get("WWW-Authenticate") == "" {
		t.Error("401 without WWW-Authenticate")
	}
	if n := segments(); n != 0 {
		t.Fatalf("%d segments stored by refused requests", n)
	}

	// Protobuf, JSON and gzip are all accepted, and answered in kind.
	if rec := post(srv, env.Token, "application/x-protobuf", pb, nil); rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-protobuf" {
		t.Fatalf("protobuf: %d", rec.Code)
	}
	rec := post(srv, env.Token, "application/json; charset=utf-8", js, nil)
	if _, err := otlpjson.DecodeResponse(rec.Body.Bytes()); rec.Code != 200 || err != nil {
		t.Fatalf("json: %d %s", rec.Code, rec.Body)
	}
	// OTLP JSON carries trace and span ids as hex. They must arrive as sent.
	withTrace := testkit.Events(t, tenant, "pod-json", 1, 1)
	withTrace[0][contract.FieldCorrelation] = map[string]any{contract.CorrTraceID: "4bf92f3577b34da6a3ce929d0e0e4736", contract.CorrSpanID: "00f067aa0ba902b7"}
	traceReq, _ := ingest.EncodeRequest(withTrace)
	traceJSON, _ := otlpjson.EncodeRequest(traceReq)
	if !strings.Contains(string(traceJSON), `"traceId":"4bf92f3577b34da6a3ce929d0e0e4736"`) {
		t.Fatalf("OTLP JSON should carry the trace id as hex: %s", traceJSON)
	}
	if rec := post(srv, env.Token, "application/json", traceJSON, nil); rec.Code != 200 {
		t.Fatalf("json with trace context: %d %s", rec.Code, rec.Body)
	}
	found := false
	_, all := stored(t, env, tenant)
	for _, ev := range all {
		if c, ok := ev[contract.FieldCorrelation].(map[string]any); ok && ev[contract.FieldEmitterInstance] == "pod-json" {
			found = c[contract.CorrTraceID] == "4bf92f3577b34da6a3ce929d0e0e4736" && c[contract.CorrSpanID] == "00f067aa0ba902b7"
		}
	}
	if !found {
		t.Fatal("the trace context sent as OTLP JSON was not stored as sent")
	}
	if rec := post(srv, env.Token, "application/x-protobuf", zipped.Bytes(), map[string]string{"Content-Encoding": "gzip"}); rec.Code != 200 {
		t.Fatalf("gzip: %d", rec.Code)
	}
	if n := segments(); n != 7 {
		t.Fatalf("%d segments after four accepted batches", n)
	}

	// An empty batch is acknowledged and writes nothing.
	empty, _ := proto.Marshal(&collogspb.ExportLogsServiceRequest{})
	if rec := post(srv, env.Token, "application/x-protobuf", empty, nil); rec.Code != 200 || segments() != 7 {
		t.Fatalf("empty batch: %d", rec.Code)
	}

	// A batch over the size limit is refused whole, compressed or not.
	srv.MaxBody = int64(len(pb) - 1)
	if rec := post(srv, env.Token, "application/x-protobuf", pb, nil); rec.Code != 413 {
		t.Fatalf("oversize: %d", rec.Code)
	}
	srv.MaxBody = int64(len(pb) - 1)
	var bomb bytes.Buffer
	zw = gzip.NewWriter(&bomb)
	zw.Write(bytes.Repeat([]byte{0}, 1<<20))
	zw.Close()
	srv.MaxBody = 1 << 16
	if rec := post(srv, env.Token, "application/x-protobuf", bomb.Bytes(), map[string]string{"Content-Encoding": "gzip"}); rec.Code != 413 {
		t.Fatalf("gzip that expands past the limit: %d", rec.Code)
	}
	if segments() != 7 {
		t.Fatal("an oversize batch was stored")
	}

	for _, target := range []string{"/v1/traces", "/"} {
		r := httptest.NewRequest(http.MethodPost, target, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != 404 {
			t.Errorf("%s: %d", target, rec.Code)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hrec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hrec, r)
	if hrec.Code != 200 || hrec.Body.String() != "ok\n" {
		t.Fatalf("healthz: %d %q", hrec.Code, hrec.Body)
	}
	r = httptest.NewRequest(http.MethodGet, "/v1/logs", nil)
	hrec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(hrec, r)
	if hrec.Code != 405 {
		t.Fatalf("GET /v1/logs: %d", hrec.Code)
	}
}

// If the evidence log cannot be written, nothing is acknowledged: the answer
// tells the collector to keep the batch and send it again.
func TestNoAcknowledgementWithoutAWrite(t *testing.T) {
	env := testkit.NewEnv(t, testkit.SQLite(t))
	clock := testkit.NewClock()
	srv := env.Ingest(t, clock)
	failing := &testkit.FailingStore{Store: env.Evidence}
	srv.Store = failing
	tenant := env.Tenant.ID
	batch := testkit.Events(t, tenant, "pod-1", 1, 4) // two retention classes, so two segments

	failing.FailNext(1)
	rec := testkit.Post(t, srv, env.Token, batch)
	if rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("storage down: %d %v", rec.Code, rec.Header())
	}
	if keys, _ := stored(t, env, tenant); len(keys) != 0 {
		t.Fatalf("segments stored: %v", keys)
	}

	// The second of two segments fails: still no acknowledgement. The first
	// segment stays, and the resend is absorbed as duplicates at sealing.
	failing.FailKey = func(key string) bool { return strings.Contains(key, "/execution/") }
	failing.FailNext(1)
	if rec := testkit.Post(t, srv, env.Token, batch); rec.Code != 503 {
		t.Fatalf("partial write acknowledged: %d", rec.Code)
	}
	if rec := testkit.Post(t, srv, env.Token, batch); rec.Code != 200 {
		t.Fatalf("resend: %d", rec.Code)
	}
	keys, events := stored(t, env, tenant)
	if len(keys) != 3 || len(events) != 6 {
		t.Fatalf("%d segments, %d lines", len(keys), len(events))
	}
	sealer := env.Sealer(clock)
	cp := env.Seal(t, sealer, clock)
	dups := 0
	for _, s := range cp.Segments {
		dups += len(s.Duplicates)
	}
	if dups != 2 {
		t.Fatalf("%d duplicates marked, want the 2 control events stored twice", dups)
	}
	if r := env.Verify(t); !r.OK() || r.Events-r.Duplicates != 4 {
		t.Fatalf("after the resend the log should hold each event once: %+v", r)
	}
}

// Ingest keeps accepting events while the database is down, and can restart
// without it.
func TestIngestDoesNotNeedTheDatabase(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	snapshot := filepath.Join(t.TempDir(), "state", "emitters.json")
	creds, err := ingest.NewCredentials(ctx, d, snapshot, testkit.Log())
	if err != nil {
		t.Fatal(err)
	}
	srv := env.Ingest(t, testkit.NewClock())
	srv.Auth = creds
	batch := func(first int) []map[string]any { return testkit.Events(t, env.Tenant.ID, "pod-1", first, 2) }
	env.Send(t, srv, batch(1))

	// A credential issued later is picked up on refresh; a revoked one stops.
	second, token2, _ := control.CreateEmitter(ctx, d, env.Tenant.ID, "collector-2", "")
	if rec := testkit.Post(t, srv, token2, batch(2)); rec.Code != 401 {
		t.Fatalf("credential accepted before it was loaded: %d", rec.Code)
	}
	if err := creds.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := testkit.Post(t, srv, token2, batch(2)); rec.Code != 200 {
		t.Fatalf("new credential: %d", rec.Code)
	}
	control.RevokeEmitter(ctx, d, second.ID)
	creds.Refresh(ctx)
	if rec := testkit.Post(t, srv, token2, batch(3)); rec.Code != 401 {
		t.Fatalf("revoked credential: %d", rec.Code)
	}

	// The database goes away.
	d.Close()
	if err := creds.Refresh(ctx); err == nil {
		t.Fatal("refresh succeeded with the database closed")
	}
	env.Send(t, srv, batch(4)) // still acknowledged

	// A new process starts with no database at all, from the snapshot.
	raw, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), env.Token) {
		t.Fatal("the snapshot holds a bearer token")
	}
	if info, _ := os.Stat(snapshot); info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode %v", info.Mode())
	}
	restarted, err := ingest.NewCredentials(ctx, d, snapshot, testkit.Log())
	if err != nil {
		t.Fatalf("could not start from the snapshot: %v", err)
	}
	srv.Auth = restarted
	env.Send(t, srv, batch(5))
	cold, err := ingest.OpenCredentials(snapshot, testkit.Log())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cold.Lookup(env.Token); !ok {
		t.Fatal("snapshot does not know the credential")
	}
	if _, ok := cold.Lookup(token2); ok {
		t.Fatal("snapshot still accepts the revoked credential")
	}
	if cold.Refresh(ctx) == nil {
		t.Fatal("refresh without a database reported success")
	}

	// With no database and no snapshot there is nothing to start from.
	if _, err := ingest.NewCredentials(ctx, d, filepath.Join(t.TempDir(), "none.json"), testkit.Log()); err == nil {
		t.Fatal("started with no credentials at all")
	}
	if _, err := ingest.OpenCredentials(filepath.Join(t.TempDir(), "none.json"), testkit.Log()); err == nil {
		t.Fatal("opened a missing snapshot")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{"), 0o600)
	if _, err := ingest.OpenCredentials(bad, testkit.Log()); err == nil {
		t.Fatal("opened a damaged snapshot")
	}
	if _, err := ingest.NewCredentials(ctx, d, bad, testkit.Log()); err == nil {
		t.Fatal("started from a damaged snapshot")
	}
	if keys, _ := stored(t, env, env.Tenant.ID); len(keys) != 8 {
		t.Fatalf("%d segments", len(keys))
	}
}
