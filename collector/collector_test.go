// Package collector_test runs the three audit components as the collector
// would: validate, redact, then signed export to a real ingest gateway.
package collector_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/agentsurf/trustgraph/collector/exporter/auditexport"
	"github.com/agentsurf/trustgraph/collector/internal/convert"
	"github.com/agentsurf/trustgraph/collector/processor/auditredact"
	"github.com/agentsurf/trustgraph/collector/processor/auditvalidate"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

var ctx = context.Background()

func logs(t *testing.T, events []map[string]any) plog.Logs {
	t.Helper()
	ld, err := convert.Logs(events)
	if err != nil {
		t.Fatal(err)
	}
	return ld
}

func events(t *testing.T, ld plog.Logs) []map[string]any {
	t.Helper()
	mapped, err := convert.Events(ld, false)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, m := range mapped {
		if m.Err != nil {
			t.Fatal(m.Err)
		}
		out = append(out, m.Event)
	}
	return out
}

func newProcessor(t *testing.T, f processor.Factory, cfg component.Config, next consumer.Logs) processor.Logs {
	t.Helper()
	p, err := f.CreateLogs(ctx, processortest.NewNopSettings(f.Type()), cfg, next)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Shutdown(ctx) })
	return p
}

const tenant = "0199be00-0000-7000-8000-00000000ac3e"

func withNote(t *testing.T, n int, note string) []map[string]any {
	evs := testkit.Events(t, tenant, "pod-1", 1, n)
	for _, ev := range evs {
		if ev[contract.FieldClass] == "sample.action" {
			ev[contract.FieldExtension].(map[string]any)["note"] = note
		}
	}
	return evs
}

func TestValidate(t *testing.T) {
	f := auditvalidate.NewFactory()
	sink := &consumertest.LogsSink{}
	p := newProcessor(t, f, f.CreateDefaultConfig(), sink)

	good := testkit.Events(t, tenant, "pod-1", 1, 4)
	if err := p.ConsumeLogs(ctx, logs(t, good)); err != nil {
		t.Fatal(err)
	}
	if sink.LogRecordCount() != 4 {
		t.Fatalf("%d records passed", sink.LogRecordCount())
	}
	// What comes out is what went in.
	out := events(t, sink.AllLogs()[0])
	for i := range good {
		a, _ := contract.Canonicalize(good[i])
		b, _ := contract.Canonicalize(out[i])
		if string(a) != string(b) {
			t.Fatalf("event %d changed in validation\n was %s\n now %s", i, a, b)
		}
	}

	// One bad event refuses the request, permanently, and names the reason.
	sink.Reset()
	bad := testkit.Events(t, tenant, "pod-1", 3, 2)
	bad[1][contract.FieldClass] = "made.up.thing"
	err := p.ConsumeLogs(ctx, logs(t, bad))
	if err == nil || !consumererror.IsPermanent(err) {
		t.Fatalf("an invalid event must be refused permanently: %v", err)
	}
	testkit.Contains(t, err.Error(), `"made.up.thing"`, "not a registered class")
	if sink.LogRecordCount() != 0 {
		t.Fatal("part of a refused request was passed on")
	}

	for name, change := range map[string]func(ev map[string]any){
		"extension": func(ev map[string]any) { ev[contract.FieldExtension].(map[string]any)["surprise"] = "x" },
		"core":      func(ev map[string]any) { ev[contract.FieldOutcome] = "ok" },
		"no id":     func(ev map[string]any) { delete(ev, contract.FieldID) },
	} {
		one := testkit.Events(t, tenant, "pod-1", 9, 1)
		change(one[0])
		if err := p.ConsumeLogs(ctx, logs(t, one)); err == nil || !consumererror.IsPermanent(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Lines read from a file have no caller to refuse: a bad one is dropped and
// the rest go on.
func TestValidateJSONLines(t *testing.T) {
	f := auditvalidate.NewFactory()
	cfg := f.CreateDefaultConfig().(*auditvalidate.Config)
	cfg.OnInvalid, cfg.JSONLines = "drop", true
	sink := &consumertest.LogsSink{}
	p := newProcessor(t, f, cfg, sink)

	good := testkit.Events(t, tenant, "pod-1", 1, 2)
	ld := plog.NewLogs()
	records := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for _, ev := range good {
		line, _ := contract.Canonicalize(ev)
		records.AppendEmpty().Body().SetStr(string(line))
	}
	records.AppendEmpty().Body().SetStr("this is not json")
	records.AppendEmpty().Body().SetStr(`["a list"]`)
	records.AppendEmpty().Body().SetStr(`{"class":"made.up.thing"}`)
	if err := p.ConsumeLogs(ctx, ld); err != nil {
		t.Fatal(err)
	}
	out := events(t, sink.AllLogs()[0])
	if len(out) != 2 || out[0][contract.FieldID] != good[0][contract.FieldID] || out[1][contract.FieldSourceID] != "svc" {
		t.Fatalf("%v", out)
	}

	// Nothing valid: nothing is passed on, and it is not an error.
	sink.Reset()
	junk := plog.NewLogs()
	junk.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("junk")
	if err := p.ConsumeLogs(ctx, junk); err != nil || sink.LogRecordCount() != 0 {
		t.Fatalf("%v, %d passed", err, sink.LogRecordCount())
	}

	// Without json_lines, a text body is not an event.
	strict := newProcessor(t, f, f.CreateDefaultConfig(), sink)
	if err := strict.ConsumeLogs(ctx, junk); err == nil {
		t.Fatal("a text line passed strict validation")
	}
}

func TestValidateConfig(t *testing.T) {
	f := auditvalidate.NewFactory()
	cfg := f.CreateDefaultConfig().(*auditvalidate.Config)
	if cfg.OnInvalid != "reject" || cfg.Validate() != nil {
		t.Fatal("default must be to reject")
	}
	cfg.OnInvalid = "ignore"
	if cfg.Validate() == nil {
		t.Fatal("unknown on_invalid accepted")
	}
	cfg.OnInvalid, cfg.Registry = "reject", t.TempDir()
	if _, err := f.CreateLogs(ctx, processortest.NewNopSettings(f.Type()), cfg, consumertest.NewNop()); err == nil {
		t.Fatal("started with an empty registry directory")
	}
	cfg.Registry = "../registry"
	if _, err := f.CreateLogs(ctx, processortest.NewNopSettings(f.Type()), cfg, consumertest.NewNop()); err != nil {
		t.Fatalf("a registry directory was refused: %v", err)
	}
}

func TestRedact(t *testing.T) {
	pub, priv, _ := redact.GenerateKey()
	f := auditredact.NewFactory()
	cfg := f.CreateDefaultConfig().(*auditredact.Config)
	if cfg.Validate() == nil {
		t.Fatal("redaction with no key configured was accepted")
	}
	cfg.PublicKey = "not a key"
	if cfg.Validate() == nil {
		t.Fatal("a bad key was accepted")
	}
	cfg.PublicKey = redact.EncodeKey(pub)
	sink := &consumertest.LogsSink{}
	p := newProcessor(t, f, cfg, sink)

	in := withNote(t, 4, "the secret memo")
	ld := logs(t, in)
	if err := p.ConsumeLogs(ctx, ld); err != nil {
		t.Fatal(err)
	}
	// The secret is nowhere in what leaves the processor.
	raw, _ := convert.Request(events(t, sink.AllLogs()[0]))
	if strings.Contains(string(raw), "the secret memo") {
		t.Fatal("the sensitive value left the collector in the clear")
	}
	reg := testkit.Registry(t)
	for i, ev := range events(t, sink.AllLogs()[0]) {
		if probs := contract.ValidateEmitted(ev, reg); len(probs) > 0 {
			t.Fatalf("a redacted event does not fit the contract: %v", probs)
		}
		cls, _ := reg.Lookup(ev[contract.FieldClass].(string), 1)
		if probs := contract.RequireRedacted(ev, cls); len(probs) > 0 {
			t.Fatalf("%v", probs)
		}
		if ev[contract.FieldClass] != "sample.action" {
			if _, has := ev[contract.FieldRedactions]; has {
				t.Fatalf("event %d has nothing sensitive but lists redactions", i)
			}
			continue
		}
		ext := ev[contract.FieldExtension].(map[string]any)
		if ext["operation"] != "transfer" {
			t.Fatal("a field that is not sensitive was changed")
		}
		got, err := redact.Open(pub, priv, ext["note"])
		if err != nil || got != "the secret memo" {
			t.Fatalf("opened %v (%v)", got, err)
		}
		if r := ev[contract.FieldRedactions].([]any); len(r) != 1 || r[0] != "extension.note" {
			t.Fatalf("redactions %v", r)
		}
	}

	// An event that cannot be read is refused, not passed on unredacted.
	unknown := testkit.Events(t, tenant, "pod-1", 1, 1)
	unknown[0][contract.FieldClass] = "made.up.thing"
	if err := p.ConsumeLogs(ctx, logs(t, unknown)); err == nil || !consumererror.IsPermanent(err) {
		t.Fatalf("unknown class: %v", err)
	}
}

// ingestServer is a real ingest gateway over a test environment, with an
// emitter whose signing key is enrolled.
type ingestServer struct {
	env     *testkit.Env
	srv     *httptest.Server
	key     ed25519.PrivateKey
	keyFile string
	token   string
	status  atomic.Int32 // when set, answer with this status instead
	hits    atomic.Int32
}

func newIngest(t *testing.T) *ingestServer {
	t.Helper()
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	emitter, token, err := control.CreateEmitter(ctx, d, env.Tenant.ID, "signed-collector", hex.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	s := &ingestServer{env: env, key: priv, token: token}
	gw := env.Ingest(t, testkit.NewClock())
	gw.Auth = testkit.StaticAuth{token: emitter, env.Token: env.Emitter}
	handler := gw.Handler()
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if code := s.status.Load(); code != 0 {
			http.Error(w, "evidence log is not available", int(code))
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(s.srv.Close)
	s.keyFile = filepath.Join(t.TempDir(), "collector.key")
	os.WriteFile(s.keyFile, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600)
	return s
}

func (s *ingestServer) stored(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	keys, _ := s.env.Evidence.List(ctx, segment.Prefix(s.env.Tenant.ID))
	for _, k := range keys {
		data, _ := s.env.Evidence.Get(ctx, k)
		lines, err := segment.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			v, _ := contract.ParseJSON(l)
			out = append(out, v.(map[string]any))
		}
	}
	return out
}

func newExporter(t *testing.T, s *ingestServer, change func(c *auditexport.Config)) exporter.Logs {
	t.Helper()
	f := auditexport.NewFactory()
	cfg := f.CreateDefaultConfig().(*auditexport.Config)
	cfg.Endpoint, cfg.Token, cfg.SigningKeyFile = s.srv.URL, configopaque.String(s.token), s.keyFile
	// No queue and no retry: the test sees each attempt's own result.
	cfg.QueueConfig = configoptional.None[exporterhelper.QueueBatchConfig]()
	cfg.RetryConfig.Enabled = false
	if change != nil {
		change(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e, err := f.CreateLogs(ctx, exportertest.NewNopSettings(f.Type()), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Shutdown(ctx) })
	return e
}

func TestExportSignsAndIngestAccepts(t *testing.T) {
	s := newIngest(t)
	e := newExporter(t, s, nil)
	sent := testkit.Events(t, s.env.Tenant.ID, "pod-1", 1, 4)
	if err := e.ConsumeLogs(ctx, logs(t, sent)); err != nil {
		t.Fatal(err)
	}
	got := s.stored(t)
	if len(got) != 4 {
		t.Fatalf("%d events stored", len(got))
	}
	pub := s.key.Public().(ed25519.PublicKey)
	for _, ev := range got {
		if ev[contract.FieldClass] == "audit.refusal" {
			t.Fatalf("ingest refused a signed event: %v", ev[contract.FieldExtension])
		}
		// The signature is kept with the event and still verifies from the
		// stored line: it shows who authored the event.
		if err := contract.VerifySignature(ev, pub); err != nil {
			t.Fatalf("stored event: %v", err)
		}
	}
}

// Ingest refuses what an enrolled emitter did not sign, and records why.
func TestIngestRefusesBadSignatures(t *testing.T) {
	s := newIngest(t)
	refusals := func() []map[string]any {
		var out []map[string]any
		for _, ev := range s.stored(t) {
			if ev[contract.FieldClass] == "audit.refusal" {
				out = append(out, ev[contract.FieldExtension].(map[string]any))
			}
		}
		return out
	}
	gw := s.env.Ingest(t, testkit.NewClock())
	emitter, _, _ := control.CreateEmitter(ctx, s.env.DB, s.env.Tenant.ID, "another", hex.EncodeToString(s.key.Public().(ed25519.PublicKey)))
	gw.Auth = testkit.StaticAuth{"t": emitter}
	send := func(evs []map[string]any) {
		t.Helper()
		if rec := testkit.Post(t, gw, "t", evs); rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}

	// Unsigned, or signed by a key that is not the enrolled one: the whole
	// batch is refused and nothing is stored, so the sender keeps it. Even
	// one such event among good ones refuses the batch.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	wrongKey := testkit.Events(t, s.env.Tenant.ID, "pod-1", 2, 1)
	contract.Sign(wrongKey[0], other)
	mixed := testkit.Events(t, s.env.Tenant.ID, "pod-1", 7, 2)
	contract.Sign(mixed[0], s.key)
	for name, batch := range map[string][]map[string]any{
		"unsigned": testkit.Events(t, s.env.Tenant.ID, "pod-1", 1, 1), "wrong key": wrongKey, "one unsigned among signed": mixed,
	} {
		rec := testkit.Post(t, gw, "t", batch)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "enrolled key") {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if n := len(s.stored(t)); n != 0 {
		t.Fatalf("%d events stored from batches signed with the wrong key", n)
	}
	// Signed, then changed.
	altered := testkit.Events(t, s.env.Tenant.ID, "pod-1", 3, 1)
	contract.Sign(altered[0], s.key)
	altered[0][contract.FieldResource] = "account-999"
	send(altered)
	// Signed correctly.
	good := testkit.Events(t, s.env.Tenant.ID, "pod-1", 4, 1)
	contract.Sign(good[0], s.key)
	send(good)

	r := refusals()
	if len(r) != 1 {
		t.Fatalf("%d refusals, want 1: %v", len(r), r)
	}
	wantDetail := []string{"does not match"}
	for i, ext := range r {
		if ext["reason"] != "bad_signature" || !strings.Contains(ext["detail"].(string), wantDetail[i]) {
			t.Errorf("refusal %d: %v", i, ext)
		}
	}
	if n := len(s.stored(t)) - 1; n != 1 {
		t.Fatalf("%d events accepted, want only the correctly signed one", n)
	}

	// An emitter with no enrolled key may send unsigned events: the direct
	// path, used by connectors.
	plain := s.env.Ingest(t, testkit.NewClock())
	if ps := s.env.Send(t, plain, testkit.Events(t, s.env.Tenant.ID, "pod-2", 1, 1)); ps.GetRejectedLogRecords() != 0 {
		t.Fatalf("unsigned event from an emitter with no key was refused: %v", ps)
	}
	// A sensitive value in the clear is refused whoever sends it.
	clear := testkit.Events(t, s.env.Tenant.ID, "pod-2", 2, 1)
	clear[0][contract.FieldExtension].(map[string]any)["note"] = "in the clear"
	if ps := s.env.Send(t, plain, clear); ps.GetRejectedLogRecords() != 1 || !strings.Contains(ps.GetErrorMessage(), "must be redacted at the collector") {
		t.Fatalf("%v", ps)
	}
	for _, ev := range s.stored(t) {
		raw, _ := contract.Canonicalize(ev)
		if strings.Contains(string(raw), "in the clear") {
			t.Fatal("a sensitive value reached the evidence log readable")
		}
	}
}

// What the exporter does with each answer decides whether an event can be
// lost: anything that might succeed later must stay in the queue.
func TestExportRetryDecisions(t *testing.T) {
	s := newIngest(t)
	e := newExporter(t, s, nil)
	batch := func() plog.Logs { return logs(t, testkit.Events(t, s.env.Tenant.ID, "pod-1", 1, 2)) }

	for _, code := range []int{503, 500, 502, 429, 401, 403, 404} {
		s.status.Store(int32(code))
		err := e.ConsumeLogs(ctx, batch())
		if err == nil || consumererror.IsPermanent(err) {
			t.Errorf("status %d must keep the batch for another try: %v", code, err)
		}
	}
	for _, code := range []int{400, 413, 415} {
		s.status.Store(int32(code))
		err := e.ConsumeLogs(ctx, batch())
		if err == nil || !consumererror.IsPermanent(err) {
			t.Errorf("status %d cannot succeed on a resend: %v", code, err)
		}
	}
	s.status.Store(0)
	if len(s.stored(t)) != 0 {
		t.Fatal("something was stored while ingest was failing")
	}

	// Ingest is not there at all.
	down := newExporter(t, s, func(c *auditexport.Config) { c.Endpoint = "http://127.0.0.1:1"; c.Timeout = time.Second })
	if err := down.ConsumeLogs(ctx, batch()); err == nil || consumererror.IsPermanent(err) || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("ingest down: %v", err)
	}

	// Ingest refuses one event of a batch: it has recorded the refusal, so
	// the batch is done and must not be sent again.
	mixed := testkit.Events(t, s.env.Tenant.ID, "pod-1", 5, 3)
	mixed[1][contract.FieldClass] = "made.up.thing"
	before := s.hits.Load()
	if err := e.ConsumeLogs(ctx, logs(t, mixed)); err != nil {
		t.Fatalf("a partly refused batch should be done: %v", err)
	}
	if s.hits.Load() != before+1 {
		t.Fatal("the batch was sent more than once")
	}
	stored := s.stored(t)
	refused := 0
	for _, ev := range stored {
		if ev[contract.FieldClass] == "audit.refusal" {
			refused++
		}
	}
	if len(stored) != 3 || refused != 1 {
		t.Fatalf("%d stored, %d refusals", len(stored), refused)
	}
}

// With the queue and retry on, a batch sent while ingest is down is delivered
// once it is back, exactly once.
func TestExportQueueDeliversAfterOutage(t *testing.T) {
	s := newIngest(t)
	s.status.Store(503)
	e := newExporter(t, s, func(c *auditexport.Config) {
		c.QueueConfig = configoptional.Some(exporterhelper.NewDefaultQueueConfig())
		c.RetryConfig.Enabled = true
		c.RetryConfig.InitialInterval = 20 * time.Millisecond
		c.RetryConfig.MaxInterval = 50 * time.Millisecond
	})
	if err := e.ConsumeLogs(ctx, logs(t, testkit.Events(t, s.env.Tenant.ID, "pod-1", 1, 4))); err != nil {
		t.Fatalf("with a queue, the collector takes the batch even while ingest is down: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.hits.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.hits.Load() < 3 || len(s.stored(t)) != 0 {
		t.Fatalf("%d attempts, %d stored", s.hits.Load(), len(s.stored(t)))
	}
	s.status.Store(0)
	deadline = time.Now().Add(5 * time.Second)
	for len(s.stored(t)) < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if n := len(s.stored(t)); n != 4 {
		t.Fatalf("%d events stored after the outage, want 4", n)
	}
}

func TestExportConfig(t *testing.T) {
	f := auditexport.NewFactory()
	def := f.CreateDefaultConfig().(*auditexport.Config)
	if def.RetryConfig.MaxElapsedTime != 0 {
		t.Fatal("the default must never give up on an audit event")
	}
	good := func() *auditexport.Config {
		c := f.CreateDefaultConfig().(*auditexport.Config)
		c.Endpoint, c.Token, c.SigningKeyFile = "https://ingest.example.com", "tok", "/k"
		return c
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(c *auditexport.Config){
		"no endpoint":  func(c *auditexport.Config) { c.Endpoint = "" },
		"bad endpoint": func(c *auditexport.Config) { c.Endpoint = "ingest.example.com" },
		"no token":     func(c *auditexport.Config) { c.Token = "" },
		"no key file":  func(c *auditexport.Config) { c.SigningKeyFile = "" },
		"no timeout":   func(c *auditexport.Config) { c.Timeout = 0 },
	} {
		c := good()
		change(c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The token never appears when the configuration is printed.
	if s := good().Token.String(); strings.Contains(s, "tok") {
		t.Fatalf("token printed as %q", s)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "bad.key"), []byte("not a key"), 0o600)
	for _, path := range []string{filepath.Join(dir, "missing.key"), filepath.Join(dir, "bad.key")} {
		c := good()
		c.SigningKeyFile = path
		if _, err := f.CreateLogs(ctx, exportertest.NewNopSettings(f.Type()), c); err == nil {
			t.Errorf("started with signing key %s", path)
		}
	}
}

// The three components in order, as the collector runs them, into a real
// ingest gateway, then sealed and verified.
func TestPipeline(t *testing.T) {
	s := newIngest(t)
	pub, priv, _ := redact.GenerateKey()
	exp := newExporter(t, s, nil)
	rf := auditredact.NewFactory()
	rcfg := rf.CreateDefaultConfig().(*auditredact.Config)
	rcfg.PublicKey = redact.EncodeKey(pub)
	red := newProcessor(t, rf, rcfg, exp)
	vf := auditvalidate.NewFactory()
	val := newProcessor(t, vf, vf.CreateDefaultConfig(), red)

	in := withNote(t, 6, "pipeline secret")
	for _, ev := range in {
		ev[contract.FieldTenant] = s.env.Tenant.ID
	}
	if err := val.ConsumeLogs(ctx, logs(t, in)); err != nil {
		t.Fatal(err)
	}
	stored := s.stored(t)
	if len(stored) != 6 {
		t.Fatalf("%d stored", len(stored))
	}
	signer := s.key.Public().(ed25519.PublicKey)
	for _, ev := range stored {
		if ev[contract.FieldClass] == "audit.refusal" {
			t.Fatalf("refused: %v", ev[contract.FieldExtension])
		}
		raw, _ := contract.Canonicalize(ev)
		if strings.Contains(string(raw), "pipeline secret") {
			t.Fatal("the secret reached the evidence log")
		}
		if err := contract.VerifySignature(ev, signer); err != nil {
			t.Fatal(err)
		}
		if ev[contract.FieldClass] == "sample.action" {
			got, err := redact.Open(pub, priv, ev[contract.FieldExtension].(map[string]any)["note"])
			if err != nil || got != "pipeline secret" {
				t.Fatalf("%v %v", got, err)
			}
		}
	}
	clock := testkit.NewClock()
	if cp := s.env.Seal(t, s.env.Sealer(clock), clock); cp == nil {
		t.Fatal("nothing sealed")
	}
	if r := s.env.Verify(t); !r.OK() || r.Events != 6 {
		t.Fatalf("%+v", r)
	}
	// An invalid event stops at the first component and nothing is stored.
	bad := testkit.Events(t, s.env.Tenant.ID, "pod-9", 1, 1)
	bad[0][contract.FieldOutcome] = "ok"
	if err := val.ConsumeLogs(ctx, logs(t, bad)); err == nil {
		t.Fatal("an invalid event went through the pipeline")
	}
	if len(s.stored(t)) != 6 {
		t.Fatal("an invalid event reached ingest")
	}
}
