package testkit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// Feed is a third party's audit log, served the way the pull connectors
// read one. Records are appended; the position is how many were read.
type Feed struct {
	URL string

	mu      sync.Mutex
	records []map[string]any
	fail    bool
}

// NewFeed starts an empty feed.
func NewFeed(t testing.TB) *Feed {
	f := &Feed{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		after, _ := strconv.Atoi(r.URL.Query().Get("after"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		end := min(after+limit, len(f.records))
		after = min(after, end)
		json.NewEncoder(w).Encode(map[string]any{"records": f.records[after:end], "next": strconv.Itoa(end)})
	}))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// Add appends a record of a type, at a time, with fields given as pairs.
func (f *Feed) Add(at time.Time, kind string, pairs ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := map[string]any{"id": fmt.Sprintf("rec-%04d", len(f.records)+1), "time": contract.FormatTime(at), "type": kind}
	for i := 0; i+1 < len(pairs); i += 2 {
		rec[pairs[i].(string)] = pairs[i+1]
	}
	f.records = append(f.records, rec)
}

// Fail makes the feed refuse requests, or stop refusing them.
func (f *Feed) Fail(on bool) { f.mu.Lock(); f.fail = on; f.mu.Unlock() }
