package testkit

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/agent"
	"github.com/agentsurf/trustgraph/internal/pack/iam"
	"github.com/agentsurf/trustgraph/internal/pack/platform"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/verify"
	"github.com/agentsurf/trustgraph/internal/view"
)

// Clock is a clock a test moves by hand.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts a clock at the current time.
func NewClock() *Clock { return &Clock{t: time.Now().UTC()} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Each reading is a little later than the last, so ids made in a loop
	// keep their order.
	c.t = c.t.Add(time.Millisecond)
	return c.t
}

func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// StaticAuth is a fixed set of credentials.
type StaticAuth map[string]control.Emitter

func (a StaticAuth) Lookup(token string) (control.Emitter, bool) { e, ok := a[token]; return e, ok }

// Ingest returns an ingest gateway writing to the environment's evidence log.
func (e *Env) Ingest(t testing.TB, clock *Clock) *ingest.Server {
	t.Helper()
	return &ingest.Server{
		Registry: Registry(t), Store: e.Evidence, Auth: StaticAuth{e.Token: e.Emitter},
		Log: Log(), Instance: "ingest-test", Now: clock.Now,
	}
}

// Send posts events to a gateway and returns how many were rejected. It fails
// the test unless the batch was acknowledged.
func (e *Env) Send(t testing.TB, srv *ingest.Server, events []map[string]any) *collogspb.ExportLogsPartialSuccess {
	t.Helper()
	rec := Post(t, srv, e.Token, events)
	if rec.Code != http.StatusOK {
		t.Fatalf("ingest answered %d: %s", rec.Code, rec.Body.String())
	}
	var resp collogspb.ExportLogsServiceResponse
	if err := proto.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.GetPartialSuccess()
}

// Post sends events as protobuf and returns the raw response.
func Post(t testing.TB, srv *ingest.Server, token string, events []map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	req, err := ingest.EncodeRequest(events)
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/x-protobuf")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	return rec
}

// Sealer returns a sealer over the environment, with a one-second settle
// window measured on the given clock.
func (e *Env) Sealer(clock *Clock) *seal.Sealer {
	return &seal.Sealer{
		Evidence: e.Evidence, Anchor: e.Anchor, DB: e.DB, Signer: e.Signer, Log: Log(),
		Settle: time.Second, Lookback: 2 * time.Hour, FullScanEvery: 300, Now: clock.Now,
	}
}

// Seal moves the clock past the settle window and seals the tenant.
func (e *Env) Seal(t testing.TB, s *seal.Sealer, clock *Clock) *seal.Checkpoint {
	t.Helper()
	clock.Advance(2 * time.Second)
	cp, err := s.SealTenant(context.Background(), e.Tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// Verify runs the verifier over the environment.
func (e *Env) Verify(t testing.TB) *verify.Report {
	t.Helper()
	r, err := verify.Run(context.Background(), verify.Options{Tenant: e.Tenant.ID, Anchor: e.Anchor, Evidence: e.Evidence})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// FailingStore wraps a store and fails writes on demand.
type FailingStore struct {
	objstore.Store
	mu       sync.Mutex
	failPuts int // fail this many Puts, then succeed
	Puts     int
	FailKey  func(key string) bool
}

// FailNext makes the next n writes fail.
func (f *FailingStore) FailNext(n int) { f.mu.Lock(); f.failPuts = n; f.mu.Unlock() }

func (f *FailingStore) Put(ctx context.Context, key string, data []byte) error {
	f.mu.Lock()
	f.Puts++
	fail := f.failPuts > 0 && (f.FailKey == nil || f.FailKey(key))
	if fail {
		f.failPuts--
	}
	f.mu.Unlock()
	if fail {
		return context.DeadlineExceeded
	}
	return f.Store.Put(ctx, key, data)
}

// Index brings the tenant's hot index and edges up to the latest checkpoint.
func (e *Env) Index(t testing.TB) {
	t.Helper()
	ix := &view.Indexer{Evidence: e.Evidence, DB: e.DB, Log: Log()}
	if _, err := ix.IndexTenant(context.Background(), e.Tenant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := (&view.Linker{DB: e.DB, Log: Log()}).LinkTenant(context.Background(), e.Tenant.ID); err != nil {
		t.Fatal(err)
	}
}

func init() {
	// Tests run with the same packs the service is built with.
	pack.Register(agent.Pack{})
	pack.Register(iam.Pack{})
	pack.Register(platform.Pack{})
}

// Indexer returns an indexer over the environment.
func (e *Env) Indexer() *view.Indexer {
	return &view.Indexer{Evidence: e.Evidence, DB: e.DB, Log: Log()}
}
