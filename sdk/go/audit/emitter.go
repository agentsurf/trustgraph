package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config configures an Emitter.
type Config struct {
	// Tenant is the tenant id the events belong to. Required.
	Tenant string
	// SourceID names the emitting system. Required.
	SourceID string
	// Endpoint is the local collector. Default http://127.0.0.1:4318.
	Endpoint string
	// Instance names this running instance. Default: a new name per process.
	Instance string
	// Timeout bounds one hand-off to the collector. Default 5 seconds.
	Timeout time.Duration
	// QueueSize bounds the fail-open events waiting to be handed off.
	// Default 1000. When it is full, new fail-open events are dropped and
	// counted.
	QueueSize int
	// HeartbeatInterval is how often the emitter reports its last sequence
	// numbers. Default 30 seconds. A negative value turns heartbeats off.
	HeartbeatInterval time.Duration
	// HTTPClient is used to reach the collector. Default: a new client.
	HTTPClient *http.Client
}

// ErrNotRecorded is returned when a fail-closed event could not be handed to
// the collector. The business action must not proceed.
var ErrNotRecorded = errors.New("audit event was not recorded")

// Emitter hands classed events to the local collector. It does five things:
// build, stamp sequence and correlation, post, wait if the class is
// fail-closed, and count drops if it is not.
type Emitter struct {
	cfg    Config
	url    string
	client *http.Client

	mu      sync.Mutex
	seq     map[string]int64
	dropped int64 // since the last heartbeat
	total   int64 // dropped since the start
	closed  bool

	queue chan map[string]any
	wg    sync.WaitGroup
	stop  chan struct{}
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// NewEmitter starts an emitter. Call Close when the process stops.
func NewEmitter(cfg Config) (*Emitter, error) {
	if !uuidRe.MatchString(cfg.Tenant) {
		return nil, errors.New("audit: Tenant must be the tenant id, a lowercase UUID")
	}
	if cfg.SourceID == "" {
		return nil, errors.New("audit: SourceID is required")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = "http://127.0.0.1:4318"
	}
	if cfg.Instance == "" {
		cfg.Instance = cfg.SourceID + "-" + randomHex(6)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1000
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 30 * time.Second
	}
	e := &Emitter{
		cfg:    cfg,
		url:    strings.TrimRight(cfg.Endpoint, "/") + "/v1/logs",
		client: cfg.HTTPClient,
		seq:    map[string]int64{},
		queue:  make(chan map[string]any, cfg.QueueSize),
		stop:   make(chan struct{}),
	}
	if e.client == nil {
		e.client = &http.Client{}
	}
	e.wg.Add(1)
	go e.handOff()
	if cfg.HeartbeatInterval > 0 {
		e.wg.Add(1)
		go e.heartbeats()
	}
	return e, nil
}

// Instance returns the emitter instance name stamped on every event.
func (e *Emitter) Instance() string { return e.cfg.Instance }

// Dropped returns how many fail-open events have been dropped since the
// emitter started.
func (e *Emitter) Dropped() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.total
}

// Emit records an event.
//
// For a fail-closed class it returns nil only once the local collector has
// the event on disk. Any error wraps ErrNotRecorded, and the business action
// must not proceed.
//
// For a fail-open class it hands the event off without waiting and returns
// nil. If the event cannot be handed off it is dropped and counted.
func (e *Emitter) Emit(ctx context.Context, d Draft) error {
	if d.data == nil {
		return errors.New("audit: Emit needs a Draft built by a class constructor")
	}
	ev, closed := e.stamp(ctx, d)
	if closed {
		if d.failClosed {
			return fmt.Errorf("%w: the emitter is closed", ErrNotRecorded)
		}
		e.drop(1)
		return nil
	}
	if d.failClosed {
		if err := e.post(ctx, ev); err != nil {
			return fmt.Errorf("%w: %v", ErrNotRecorded, err)
		}
		return nil
	}
	select {
	case e.queue <- ev:
	default:
		e.drop(1)
	}
	return nil
}

func (e *Emitter) drop(n int64) {
	e.mu.Lock()
	e.dropped += n
	e.total += n
	e.mu.Unlock()
}

// stamp adds what only the emitter knows: id, tenant, source, instance, the
// next sequence number for the class, the time and the correlation.
func (e *Emitter) stamp(ctx context.Context, d Draft) (map[string]any, bool) {
	ev := d.Map()
	now := time.Now()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, true
	}
	e.seq[d.Class()]++
	seq := e.seq[d.Class()]
	e.mu.Unlock()
	ev["id"] = newUUIDv7(now)
	ev["tenant"] = e.cfg.Tenant
	ev["source_id"] = e.cfg.SourceID
	ev["emitter_instance"] = e.cfg.Instance
	ev["emitter_seq"] = seq
	ev["event_time"] = now.UTC().Format("2006-01-02T15:04:05.999999999Z")
	ev["_time_unix_nano"] = now.UnixNano()
	if c, ok := CorrelationFrom(ctx); ok {
		if f := c.fields(); len(f) > 0 {
			ev["correlation"] = f
		}
	}
	return ev, false
}

// handOff sends fail-open events to the collector, one at a time. A failure
// is a drop: a fail-open event is never retried by the SDK.
func (e *Emitter) handOff() {
	defer e.wg.Done()
	for ev := range e.queue {
		ctx, cancel := context.WithTimeout(context.Background(), e.cfg.Timeout)
		if err := e.post(ctx, ev); err != nil {
			e.drop(1)
		}
		cancel()
	}
}

func (e *Emitter) heartbeats() {
	defer e.wg.Done()
	tick := time.NewTicker(e.cfg.HeartbeatInterval)
	defer tick.Stop()
	for {
		select {
		case <-e.stop:
			return
		case <-tick.C:
			if d, err := e.heartbeat("running"); err == nil {
				e.Emit(context.Background(), d)
			}
		}
	}
}

// heartbeat reports the last sequence number per class, so a quiet emitter
// and a dead one look different.
func (e *Emitter) heartbeat(state string) (Draft, error) {
	e.mu.Lock()
	last := make(map[string]any, len(e.seq))
	for class, n := range e.seq {
		last[class] = n
	}
	dropped := e.dropped
	e.dropped = 0
	e.mu.Unlock()
	p := EmitterHeartbeatParams{
		Core:    Core{Principal: []Principal{{Kind: "service", ID: e.cfg.SourceID}}, Outcome: "succeeded"},
		LastSeq: last,
		State:   state,
	}
	if dropped > 0 {
		p.Dropped = &dropped
	}
	return EmitterHeartbeat(p)
}

// Close hands off what is waiting, sends a final heartbeat and stops the
// emitter. Events emitted afterwards are refused.
func (e *Emitter) Close(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()
	final, err := e.heartbeat("final")
	var ev map[string]any
	if err == nil {
		ev, _ = e.stamp(ctx, final)
	}
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	close(e.stop)
	close(e.queue)
	e.wg.Wait()
	if ev == nil {
		return err
	}
	// The final heartbeat goes last and is waited for, so a clean stop is
	// told apart from a kill.
	if err := e.post(ctx, ev); err != nil {
		return fmt.Errorf("final heartbeat not sent: %w", err)
	}
	return nil
}

// post sends one event to the collector as OTLP JSON and waits for its
// answer. The collector answers only once the event is on its disk.
func (e *Emitter) post(ctx context.Context, ev map[string]any) error {
	body, err := json.Marshal(otlpRequest(ev))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("the collector at %s is not reachable: %v", e.cfg.Endpoint, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the collector answered %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	return nil
}

// otlpRequest renders one event as an OTLP logs export request in JSON, as
// docs/spec/otlp-mapping.md defines.
func otlpRequest(ev map[string]any) map[string]any {
	str := func(k string) string { s, _ := ev[k].(string); return s }
	attr := func(key string, v any) map[string]any { return map[string]any{"key": key, "value": anyValue(v)} }

	attrs := []any{}
	for _, m := range []struct{ field, name string }{
		{"id", "audit.id"}, {"class_version", "audit.class_version"}, {"tenant", "audit.tenant"},
		{"emitter_seq", "audit.seq"}, {"principal", "audit.principal"}, {"action", "audit.action"},
		{"outcome", "audit.outcome"}, {"resource", "audit.resource"}, {"authority", "audit.authority"},
		{"payload_ref", "audit.payload_ref"}, {"payload_hash", "audit.payload_hash"},
	} {
		if v, ok := ev[m.field]; ok {
			attrs = append(attrs, attr(m.name, v))
		}
	}
	record := map[string]any{
		"eventName":    str("class"),
		"timeUnixNano": strconv.FormatInt(ev["_time_unix_nano"].(int64), 10),
		"body":         anyValue(ev["extension"]),
	}
	if corr, ok := ev["correlation"].(map[string]any); ok {
		if s, _ := corr["trace_id"].(string); s != "" {
			record["traceId"] = s
		}
		if s, _ := corr["span_id"].(string); s != "" {
			record["spanId"] = s
		}
		if s, _ := corr["chain_id"].(string); s != "" {
			attrs = append(attrs, attr("audit.chain_id", s))
		}
		if s, _ := corr["request_id"].(string); s != "" {
			attrs = append(attrs, attr("audit.request_id", s))
		}
	}
	record["attributes"] = attrs
	return map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{
			attr("service.name", str("source_id")), attr("service.instance.id", str("emitter_instance")),
		}},
		"scopeLogs": []any{map[string]any{"logRecords": []any{record}}},
	}}}
}

func anyValue(v any) map[string]any {
	switch t := v.(type) {
	case string:
		return map[string]any{"stringValue": t}
	case bool:
		return map[string]any{"boolValue": t}
	case int:
		return map[string]any{"intValue": strconv.Itoa(t)}
	case int64:
		return map[string]any{"intValue": strconv.FormatInt(t, 10)}
	case float64:
		if t == math.Trunc(t) && math.Abs(t) <= maxSafeInteger {
			return map[string]any{"intValue": strconv.FormatInt(int64(t), 10)}
		}
		return map[string]any{"doubleValue": t}
	case []any:
		values := make([]any, len(t))
		for i, e := range t {
			values[i] = anyValue(e)
		}
		return map[string]any{"arrayValue": map[string]any{"values": values}}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		values := make([]any, len(keys))
		for i, k := range keys {
			values[i] = map[string]any{"key": k, "value": anyValue(t[k])}
		}
		return map[string]any{"kvlistValue": map[string]any{"values": values}}
	}
	return map[string]any{}
}
