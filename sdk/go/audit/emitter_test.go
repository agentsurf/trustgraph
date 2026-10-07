package audit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/otlpjson"
	"github.com/agentsurf/trustgraph/internal/registry"
)

const testTenant = "0199be00-0000-7000-8000-00000000ac3e"

// fakeCollector accepts OTLP JSON the way the real collector does, maps each
// record with the service's own contract code, and can be told to fail.
type fakeCollector struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	events []map[string]any
	status int
	delay  time.Duration
}

func newFakeCollector(t *testing.T) *fakeCollector {
	f := &fakeCollector{t: t, status: 200}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		status, delay := f.status, f.delay
		f.mu.Unlock()
		time.Sleep(delay)
		if r.URL.Path != "/v1/logs" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "wrong path or content type", 404)
			return
		}
		if status != 200 {
			http.Error(w, "sending queue is full", status)
			return
		}
		req, err := otlpjson.DecodeRequest(body)
		if err != nil {
			t.Errorf("the SDK sent something that is not OTLP JSON: %v\n%s", err, body)
			http.Error(w, err.Error(), 400)
			return
		}
		f.mu.Lock()
		for _, m := range contract.DecodeRequest(req, false) {
			if m.Err != nil {
				t.Errorf("the SDK sent a record that does not map: %v", m.Err)
			}
			f.events = append(f.events, m.Event)
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCollector) set(status int, delay time.Duration) {
	f.mu.Lock()
	f.status, f.delay = status, delay
	f.mu.Unlock()
}

func (f *fakeCollector) got() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any{}, f.events...)
}

func (f *fakeCollector) ofClass(class string) []map[string]any {
	var out []map[string]any
	for _, ev := range f.got() {
		if ev["class"] == class {
			out = append(out, ev)
		}
	}
	return out
}

// waitDrops waits for n audit.drop records and returns their extensions.
func (f *fakeCollector) waitDrops(n int) []map[string]any {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(f.ofClass("audit.drop")) < n {
		if time.Now().After(deadline) {
			f.t.Fatalf("collector has %d drop records, want %d", len(f.ofClass("audit.drop")), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	var out []map[string]any
	for _, ev := range f.ofClass("audit.drop") {
		out = append(out, ev["extension"].(map[string]any))
	}
	return out
}

func (f *fakeCollector) waitFor(n int) []map[string]any {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(f.got()) < n {
		if time.Now().After(deadline) {
			f.t.Fatalf("collector has %d events, want %d", len(f.got()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return f.got()
}

func newTestEmitter(t *testing.T, f *fakeCollector, change func(c *Config)) *Emitter {
	t.Helper()
	cfg := Config{Tenant: testTenant, SourceID: "svc", Endpoint: f.srv.URL, HeartbeatInterval: -1, Timeout: 2 * time.Second}
	if change != nil {
		change(&cfg)
	}
	e, err := NewEmitter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(context.Background()) })
	return e
}

var who = []Principal{{Kind: "human", ID: "alice", System: "okta"}, {Kind: "service", ID: "svc"}}

func action(op string) SampleActionParams {
	return SampleActionParams{Core: Core{Principal: who, Outcome: "attempted", Resource: "account-1", Authority: "grant-1"}, Operation: op}
}

func view(page string) SampleViewParams {
	return SampleViewParams{Core: Core{Principal: who, Outcome: "succeeded"}, Page: page}
}

func TestEmittedEventsFitTheContract(t *testing.T) {
	reg, probs := registry.Load("../../../registry")
	if len(probs) > 0 {
		t.Fatal(probs)
	}
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, nil)
	chain := NewChain().ForCall()
	ctx := WithCorrelation(context.Background(), chain)

	amount, note := 12.5, "a secret"
	p := action("transfer")
	p.Amount, p.Note = &amount, &note
	for i := 0; i < 3; i++ {
		if err := e.SampleAction(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	// A fail-closed emit has returned, so the collector already has it.
	events := f.got()
	if len(events) != 3 {
		t.Fatalf("fail-closed emits returned before the collector had the events: %d", len(events))
	}
	if err := e.SampleView(context.Background(), view("/home")); err != nil {
		t.Fatal(err)
	}
	events = f.waitFor(4)

	ids := map[string]bool{}
	for i, ev := range events {
		if probs := contract.ValidateEmitted(ev, reg); len(probs) > 0 {
			t.Fatalf("event %d does not fit the contract: %v", i, probs)
		}
		ids[ev["id"].(string)] = true
		if ev["tenant"] != testTenant || ev["source_id"] != "svc" || ev["emitter_instance"] != e.Instance() {
			t.Fatalf("stamps wrong: %v", ev)
		}
	}
	if len(ids) != 4 {
		t.Fatal("event ids repeat")
	}
	// Sequence is per class, from 1, with no gaps.
	for i := 0; i < 3; i++ {
		if events[i]["emitter_seq"] != float64(i+1) || events[i]["class"] != "sample.action" {
			t.Fatalf("event %d: seq %v class %v", i, events[i]["emitter_seq"], events[i]["class"])
		}
	}
	if events[3]["emitter_seq"] != float64(1) || events[3]["class"] != "sample.view" {
		t.Fatalf("a second class should start its own sequence: %v", events[3])
	}
	first := events[0]
	ext := first["extension"].(map[string]any)
	if ext["amount"] != 12.5 || ext["note"] != "a secret" || ext["operation"] != "transfer" {
		t.Fatalf("extension %v", ext)
	}
	corr := first["correlation"].(map[string]any)
	if corr["chain_id"] != chain.ChainID || corr["trace_id"] != chain.TraceID || corr["span_id"] != chain.SpanID || corr["request_id"] != chain.ChainID+"."+chain.SpanID {
		t.Fatalf("correlation %v", corr)
	}
	if _, ok := events[3]["correlation"]; ok {
		t.Fatal("an event emitted with no correlation carries one")
	}
	if first["resource"] != "account-1" || first["authority"] != "grant-1" || first["action"] != "sample.action" {
		t.Fatalf("core %v", first)
	}
	when, err := time.Parse(time.RFC3339Nano, first["event_time"].(string))
	if err != nil || time.Since(when) > time.Minute || time.Since(when) < 0 {
		t.Fatalf("event_time %v", first["event_time"])
	}
}

// A fail-closed emit fails when the collector cannot take the event, and the
// caller is told not to proceed.
func TestFailClosed(t *testing.T) {
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, nil)
	ctx := context.Background()

	f.set(503, 0) // the collector's queue is full
	err := e.SampleAction(ctx, action("transfer"))
	if !errors.Is(err, ErrNotRecorded) || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "sending queue is full") {
		t.Fatalf("queue full: %v", err)
	}
	f.set(400, 0) // the collector refused the event
	if err := e.SampleAction(ctx, action("transfer")); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("refused: %v", err)
	}
	f.set(200, 0)
	if err := e.SampleAction(ctx, action("transfer")); err != nil {
		t.Fatal(err)
	}
	if e.Dropped() != 0 {
		t.Fatal("a failed fail-closed emit was counted as a drop; it is an error, not a drop")
	}
	// The sequence number was used by each attempt: the hole is visible.
	if got := f.ofClass("sample.action"); len(got) != 1 || got[0]["emitter_seq"] != float64(3) {
		t.Fatalf("%v", got)
	}

	// Slower than the timeout.
	slow := newTestEmitter(t, f, func(c *Config) { c.Timeout = 50 * time.Millisecond })
	f.set(200, 300*time.Millisecond)
	if err := slow.SampleAction(ctx, action("transfer")); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("timeout: %v", err)
	}
	f.set(200, 0)

	// The collector is not there at all.
	f.srv.Close()
	err = e.SampleAction(ctx, action("transfer"))
	if !errors.Is(err, ErrNotRecorded) || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("collector down: %v", err)
	}

	// A draft that does not fit its class never reaches the wire.
	if err := e.SampleAction(ctx, SampleActionParams{}); err == nil || errors.Is(err, ErrNotRecorded) {
		t.Fatalf("invalid draft: %v", err)
	}
	if err := e.Emit(ctx, Draft{}); err == nil {
		t.Fatal("a zero Draft was emitted")
	}
}

// A fail-open emit never blocks and never fails; what cannot be handed off
// is dropped and counted.
func TestFailOpen(t *testing.T) {
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, nil)
	ctx := context.Background()

	f.set(200, 100*time.Millisecond)
	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := e.SampleView(ctx, view("/a")); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took > 80*time.Millisecond {
		t.Fatalf("fail-open emits waited for the collector: %v", took)
	}
	f.waitFor(5)
	if e.Dropped() != 0 {
		t.Fatalf("dropped %d", e.Dropped())
	}

	// The collector refuses: each event is dropped, none retried.
	f.set(503, 0)
	for i := 0; i < 3; i++ {
		if err := e.SampleView(ctx, view("/b")); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.Dropped() != 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if e.Dropped() != 3 || len(f.ofClass("sample.view")) != 5 {
		t.Fatalf("dropped %d, collector has %d", e.Dropped(), len(f.ofClass("sample.view")))
	}

	// The hand-off queue is full: drops are immediate and counted.
	f.set(200, 200*time.Millisecond)
	small := newTestEmitter(t, f, func(c *Config) { c.QueueSize = 2 })
	for i := 0; i < 10; i++ {
		small.SampleView(ctx, view("/c"))
	}
	if d := small.Dropped(); d < 7 || d > 8 {
		t.Fatalf("with a queue of 2 and a slow collector, 7 or 8 of 10 should drop; dropped %d", d)
	}
	f.set(200, 0)
}

func TestHeartbeatAndClose(t *testing.T) {
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, func(c *Config) { c.HeartbeatInterval = 40 * time.Millisecond })
	ctx := context.Background()
	e.SampleAction(ctx, action("transfer"))
	e.SampleAction(ctx, action("transfer"))
	f.set(503, 0)
	e.SampleView(ctx, view("/dropped"))
	deadline := time.Now().Add(5 * time.Second)
	for e.Dropped() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	f.set(200, 0)

	heartbeats := func() []map[string]any {
		var out []map[string]any
		for _, ev := range f.got() {
			if ev["class"] == "emitter.heartbeat" {
				out = append(out, ev)
			}
		}
		return out
	}
	deadline = time.Now().Add(5 * time.Second)
	for len(heartbeats()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	hbs := heartbeats()
	if len(hbs) < 2 {
		t.Fatalf("%d heartbeats", len(hbs))
	}
	var sawDrop bool
	for _, hb := range hbs {
		ext := hb["extension"].(map[string]any)
		last := ext["last_seq"].(map[string]any)
		if ext["state"] != "running" || last["sample.action"] != float64(2) || last["sample.view"] != float64(1) {
			t.Fatalf("heartbeat %v", ext)
		}
		if d, ok := ext["dropped"]; ok {
			if d != float64(1) {
				t.Fatalf("dropped %v", d)
			}
			sawDrop = true
		}
	}
	if !sawDrop {
		t.Fatal("no heartbeat reported the dropped event")
	}

	// A clean stop sends a final heartbeat, last.
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	all := f.got()
	final := all[len(all)-1]
	if final["class"] != "emitter.heartbeat" || final["extension"].(map[string]any)["state"] != "final" {
		t.Fatalf("last event after Close: %v", final)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal("closing twice failed")
	}
	// After Close nothing more is accepted.
	if err := e.SampleAction(ctx, action("late")); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("fail-closed emit after Close: %v", err)
	}
	before := e.Dropped()
	if err := e.SampleView(ctx, view("/late")); err != nil || e.Dropped() != before+1 {
		t.Fatalf("fail-open emit after Close: %v, dropped %d", err, e.Dropped())
	}
	if len(f.got()) != len(all) {
		t.Fatal("an event reached the collector after Close")
	}
}

// Every sequence number the emitter issues is either sent or reported in an
// audit.drop record, with the reason. Nothing it knows about is left as an
// unexplained hole.
func TestDropRecords(t *testing.T) {
	reg, probs := registry.Load("../../../registry")
	if len(probs) > 0 {
		t.Fatal(probs)
	}
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, nil)
	ctx := context.Background()

	// Fail-closed emits that fail: numbers 1 to 3, for three reasons.
	f.set(503, 0)
	e.SampleAction(ctx, action("a"))
	e.SampleAction(ctx, action("b"))
	f.set(400, 0)
	e.SampleAction(ctx, action("c"))
	// Fail-open events the collector would not take: numbers 1 and 2.
	f.set(503, 0)
	e.SampleView(ctx, view("/x"))
	e.SampleView(ctx, view("/y"))
	deadline := time.Now().Add(5 * time.Second)
	for e.Dropped() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(f.got()) != 0 {
		t.Fatal("something was accepted while the collector was refusing")
	}

	// The collector is back. The next event that gets through carries the
	// drop records after it.
	f.set(200, 0)
	if err := e.SampleAction(ctx, action("d")); err != nil {
		t.Fatal(err)
	}
	drops := f.waitDrops(3)
	got := map[string]map[string]any{}
	for _, d := range drops {
		got[d["dropped_class"].(string)+"/"+d["reason"].(string)] = d
	}
	want := map[string][3]float64{
		"sample.action/spool_full":        {1, 2, 2},
		"sample.action/collector_refused": {3, 3, 1},
		"sample.view/spool_full":          {1, 2, 2},
	}
	for key, w := range want {
		d := got[key]
		if d == nil || d["first_seq"] != w[0] || d["last_seq"] != w[1] || d["count"] != w[2] || d["emitter_instance"] != e.Instance() {
			t.Errorf("%s: %v, want first %v last %v count %v", key, d, w[0], w[1], w[2])
		}
	}
	for i, ev := range f.ofClass("audit.drop") {
		if probs := contract.ValidateEmitted(ev, reg); len(probs) > 0 {
			t.Fatalf("drop record does not fit the contract: %v", probs)
		}
		if ev["emitter_seq"] != float64(i+1) {
			t.Fatalf("drop records have their own sequence from 1: %v", ev["emitter_seq"])
		}
	}
	// Reported once: nothing more arrives.
	e.SampleAction(ctx, action("e"))
	time.Sleep(100 * time.Millisecond)
	if n := len(f.ofClass("audit.drop")); n != 3 {
		t.Fatalf("%d drop records, want 3", n)
	}
}

// A drop record that cannot be delivered is kept and sent again, as the same
// event, so the numbers it accounts for are never left unexplained while the
// emitter lives.
func TestDropRecordIsRetried(t *testing.T) {
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, nil)
	ctx := context.Background()
	f.srv.Config.SetKeepAlivesEnabled(false)

	f.set(503, 0)
	e.SampleAction(ctx, action("lost"))
	// Still down when Close tries to report it.
	closeCtx, cancel := context.WithTimeout(ctx, time.Second)
	e2 := newTestEmitter(t, f, nil)
	e2.SampleAction(closeCtx, action("lost too"))
	cancel()
	if len(f.got()) != 0 {
		t.Fatal("accepted while down")
	}
	// Back up: the first emitter's record goes out with its next event.
	f.set(200, 0)
	e.SampleAction(ctx, action("ok"))
	drops := f.waitDrops(1)
	if drops[0]["first_seq"] != float64(1) || drops[0]["reason"] != "spool_full" {
		t.Fatalf("%v", drops[0])
	}
	// The second emitter reports on Close, before its final heartbeat.
	if err := e2.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var fromE2 []map[string]any
	for _, ev := range f.got() {
		if ev["emitter_instance"] == e2.Instance() {
			fromE2 = append(fromE2, ev)
		}
	}
	if len(fromE2) != 2 || fromE2[0]["class"] != "audit.drop" || fromE2[1]["class"] != "emitter.heartbeat" {
		t.Fatalf("on Close, the drop record then the final heartbeat: %v", fromE2)
	}
	// The final heartbeat counts the drop record's own sequence number.
	last := fromE2[1]["extension"].(map[string]any)["last_seq"].(map[string]any)
	if last["audit.drop"] != float64(1) || last["sample.action"] != float64(1) {
		t.Fatalf("%v", last)
	}
}

// The fault hook takes a sequence number and sends nothing: a loss the
// emitter does not report, for testing that the service notices.
func TestFaultWithhold(t *testing.T) {
	f := newFakeCollector(t)
	e := newTestEmitter(t, f, func(c *Config) {
		c.FaultWithhold = func(class string, seq int64) bool { return class == "sample.action" && seq >= 2 && seq <= 3 }
	})
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := e.SampleAction(ctx, action("x")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	var seqs []float64
	for _, ev := range f.ofClass("sample.action") {
		seqs = append(seqs, ev["emitter_seq"].(float64))
	}
	if len(seqs) != 3 || seqs[0] != 1 || seqs[1] != 4 || seqs[2] != 5 {
		t.Fatalf("%v", seqs)
	}
	if len(f.ofClass("audit.drop")) != 0 || e.Dropped() != 0 {
		t.Fatal("a withheld event was reported; it must look like a loss")
	}
}

func TestEmitterConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no tenant":     {SourceID: "svc"},
		"tenant a name": {Tenant: "acme", SourceID: "svc"},
		"no source":     {Tenant: testTenant},
	} {
		if _, err := NewEmitter(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a, _ := NewEmitter(Config{Tenant: testTenant, SourceID: "svc", HeartbeatInterval: -1})
	b, _ := NewEmitter(Config{Tenant: testTenant, SourceID: "svc", HeartbeatInterval: -1})
	defer a.Close(context.Background())
	defer b.Close(context.Background())
	if a.Instance() == b.Instance() || !strings.HasPrefix(a.Instance(), "svc-") {
		t.Fatalf("instances %s %s", a.Instance(), b.Instance())
	}
	if a.url != "http://127.0.0.1:4318/v1/logs" {
		t.Fatalf("default endpoint: %s", a.url)
	}
}

func TestCorrelation(t *testing.T) {
	root := NewChain()
	if !uuidV7Re.MatchString(root.ChainID) || len(root.TraceID) != 32 || len(root.SpanID) != 16 || root.RequestID != "" {
		t.Fatalf("%+v", root)
	}
	child := root.ChildSpan()
	if child.TraceID != root.TraceID || child.ChainID != root.ChainID || child.SpanID == root.SpanID {
		t.Fatalf("%+v", child)
	}
	call := root.ForCall()
	if call.RequestID != root.ChainID+"."+call.SpanID || len(call.RequestID) != 53 || call.SpanID == root.SpanID {
		t.Fatalf("%+v", call)
	}
	if again := root.ForCall(); again.RequestID == call.RequestID {
		t.Fatal("two calls share a request id")
	}

	// Out on one hop, in on the next: the chain id is unchanged.
	h := http.Header{}
	h.Set("baggage", "user=alice, audit.chain_id=stale;prop=1")
	call.Inject(h)
	if h.Get("traceparent") != "00-"+call.TraceID+"-"+call.SpanID+"-01" || h.Get("audit-chain-id") != root.ChainID {
		t.Fatalf("%v", h)
	}
	if got := h.Get("baggage"); got != "user=alice,audit.chain_id="+root.ChainID {
		t.Fatalf("baggage %q", got)
	}
	in := CorrelationFromHeaders(h)
	if in.ChainID != root.ChainID || in.TraceID != root.TraceID || in.SpanID != call.SpanID || in.RequestID != "" {
		t.Fatalf("%+v", in)
	}
	// The chain id is read from baggage when the header is absent.
	h.Del("audit-chain-id")
	if got := CorrelationFromHeaders(h); got.ChainID != root.ChainID {
		t.Fatalf("from baggage: %+v", got)
	}
	// With nothing usable, a new chain and trace start.
	for _, bad := range []http.Header{
		{}, {"Traceparent": {"garbage"}, "Audit-Chain-Id": {"not-a-uuid"}},
		{"Traceparent": {"00-" + strings.Repeat("0", 32) + "-" + strings.Repeat("1", 16) + "-01"}},
	} {
		got := CorrelationFromHeaders(bad)
		if !uuidV7Re.MatchString(got.ChainID) || len(got.TraceID) != 32 || got.TraceID == strings.Repeat("0", 32) || len(got.SpanID) != 16 {
			t.Fatalf("%v gave %+v", bad, got)
		}
	}
	if _, ok := CorrelationFrom(context.Background()); ok {
		t.Fatal("an empty context has a correlation")
	}
	if got, ok := CorrelationFrom(WithCorrelation(context.Background(), root)); !ok || got != root {
		t.Fatal("correlation not carried by the context")
	}
	(Correlation{}).Inject(h) // must not panic or write empties
	raw, _ := json.Marshal(otlpRequest(map[string]any{"class": "c", "_time_unix_nano": int64(1), "extension": map[string]any{"l": []any{true, 1, int64(2), 1.5, nil}}}))
	if !strings.Contains(string(raw), `"intValue":"2"`) || !strings.Contains(string(raw), `"doubleValue":1.5`) {
		t.Fatalf("%s", raw)
	}
}
