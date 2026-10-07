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
	// Trace, when set, is called once for every event the emitter stamps,
	// with its id and what became of it: nil when the collector took it,
	// otherwise the reason it was not handed off. It is for diagnostics and
	// test ledgers, and must not block.
	Trace func(class string, seq int64, id string, err error)
	// FaultWithhold is for testing completeness accounting. When it returns
	// true for an event, the event takes its sequence number and is then
	// silently not sent and not reported: a loss.
	FaultWithhold func(class string, seq int64) bool
}

// Reasons an event was not handed off, as audit.drop records them.
const (
	reasonSpoolFull   = "spool_full"            // the collector's spool, or the hand-off queue, was full
	reasonUnavailable = "collector_unavailable" // the collector could not be reached
	reasonRefused     = "collector_refused"     // the collector refused the event
)

type seqRange struct{ first, last int64 }

type dropKey struct{ class, reason string }

// collectorError is an answer from the collector other than success.
type collectorError struct {
	status int
	msg    string
}

func (e *collectorError) Error() string { return e.msg }

func reasonFor(err error) string {
	var ce *collectorError
	if errors.As(err, &ce) {
		// OTLP names the answers worth retrying: 429, 502, 503 and 504. Any
		// other answer means the collector will not take this event.
		switch ce.status {
		case http.StatusServiceUnavailable, http.StatusTooManyRequests:
			return reasonSpoolFull
		case http.StatusBadGateway, http.StatusGatewayTimeout:
			return reasonUnavailable
		}
		return reasonRefused
	}
	return reasonUnavailable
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
	// Sequence numbers issued but not handed off, by class and reason, until
	// an audit.drop record for them is built; and the records built but not
	// yet delivered. Every number the emitter issues is thereby either sent
	// or reported.
	notSent map[dropKey][]seqRange
	unsent  []map[string]any
	kick    chan struct{}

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
		cfg:     cfg,
		url:     strings.TrimRight(cfg.Endpoint, "/") + "/v1/logs",
		client:  cfg.HTTPClient,
		seq:     map[string]int64{},
		queue:   make(chan map[string]any, cfg.QueueSize),
		stop:    make(chan struct{}),
		notSent: map[dropKey][]seqRange{},
		kick:    make(chan struct{}, 1),
	}
	if e.client == nil {
		e.client = &http.Client{}
	}
	e.wg.Add(2)
	go e.handOff()
	go e.reportDrops()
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
		e.mu.Lock()
		e.dropped++
		e.total++
		e.mu.Unlock()
		return nil
	}
	if e.cfg.FaultWithhold != nil && e.cfg.FaultWithhold(d.Class(), ev["emitter_seq"].(int64)) {
		return nil
	}
	if d.failClosed {
		err := e.post(ctx, ev)
		e.trace(ev, err)
		if err != nil {
			// The number was issued and the event is not recorded. The
			// caller is told, and a drop record will say so too.
			e.notHandedOff(ev, reasonFor(err), false)
			return fmt.Errorf("%w: %v", ErrNotRecorded, err)
		}
		e.wake()
		return nil
	}
	select {
	case e.queue <- ev:
	default:
		e.trace(ev, errors.New("the hand-off queue is full"))
		e.notHandedOff(ev, reasonSpoolFull, true)
	}
	return nil
}

func (e *Emitter) trace(ev map[string]any, err error) {
	if e.cfg.Trace != nil {
		class, _ := ev["class"].(string)
		seq, _ := ev["emitter_seq"].(int64)
		id, _ := ev["id"].(string)
		e.cfg.Trace(class, seq, id, err)
	}
}

// notHandedOff notes that an event's sequence number was issued and the
// event was not sent, so that an audit.drop record accounts for the number.
func (e *Emitter) notHandedOff(ev map[string]any, reason string, failOpen bool) {
	class, _ := ev["class"].(string)
	seq, _ := ev["emitter_seq"].(int64)
	e.mu.Lock()
	defer e.mu.Unlock()
	if failOpen {
		e.dropped++
		e.total++
	}
	if class == "audit.drop" {
		return // a drop record is retried, never itself reported as dropped
	}
	key := dropKey{class, reason}
	ranges := e.notSent[key]
	if n := len(ranges); n > 0 && ranges[n-1].last == seq-1 {
		ranges[n-1].last = seq
	} else {
		ranges = append(ranges, seqRange{seq, seq})
	}
	e.notSent[key] = ranges
}

// wake asks for pending drop records to be sent: the collector just took an
// event, so it is likely to take these.
func (e *Emitter) wake() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

func (e *Emitter) reportDrops() {
	defer e.wg.Done()
	for {
		select {
		case <-e.stop:
			return
		case <-e.kick:
			e.flushDrops(context.Background())
		}
	}
}

// flushDrops builds an audit.drop record for every run of numbers not yet
// reported and delivers what it can. A record that cannot be delivered is
// kept, unchanged, and sent again later: the same id, so a resend is
// recognised.
func (e *Emitter) flushDrops(ctx context.Context) {
	e.mu.Lock()
	keys := make([]dropKey, 0, len(e.notSent))
	for k := range e.notSent {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].class != keys[j].class {
			return keys[i].class < keys[j].class
		}
		return keys[i].reason < keys[j].reason
	})
	type pending struct {
		key dropKey
		r   seqRange
	}
	var build []pending
	for _, k := range keys {
		for _, r := range e.notSent[k] {
			build = append(build, pending{k, r})
		}
	}
	e.notSent = map[dropKey][]seqRange{}
	closed := e.closed
	e.mu.Unlock()

	for _, p := range build {
		d, err := AuditDrop(AuditDropParams{
			Core:            Core{Principal: []Principal{{Kind: "service", ID: e.cfg.SourceID}}, Outcome: "failed"},
			EmitterInstance: e.cfg.Instance, DroppedClass: p.key.class,
			FirstSeq: p.r.first, LastSeq: p.r.last, Count: p.r.last - p.r.first + 1, Reason: p.key.reason,
		})
		if err != nil {
			continue
		}
		ev, _ := e.stampOpen(ctx, d, closed)
		e.mu.Lock()
		e.unsent = append(e.unsent, ev)
		e.mu.Unlock()
	}
	for {
		e.mu.Lock()
		if len(e.unsent) == 0 {
			e.mu.Unlock()
			return
		}
		ev := e.unsent[0]
		e.mu.Unlock()
		if err := e.post(ctx, ev); err != nil {
			return // kept for the next try
		}
		e.mu.Lock()
		e.unsent = e.unsent[1:]
		e.mu.Unlock()
	}
}

// stamp adds what only the emitter knows: id, tenant, source, instance, the
// next sequence number for the class, the time and the correlation.
func (e *Emitter) stamp(ctx context.Context, d Draft) (map[string]any, bool) {
	return e.stampOpen(ctx, d, false)
}

// stampOpen is stamp, optionally for an emitter that is closing and still
// has its own last records to send.
func (e *Emitter) stampOpen(ctx context.Context, d Draft, evenIfClosed bool) (map[string]any, bool) {
	ev := d.Map()
	now := time.Now()
	e.mu.Lock()
	if e.closed && !evenIfClosed {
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
		err := e.post(ctx, ev)
		e.trace(ev, err)
		if err != nil {
			e.notHandedOff(ev, reasonFor(err), true)
		} else {
			e.wake()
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

// Close hands off what is waiting, reports what was not handed off, sends a
// final heartbeat and stops the emitter. Events emitted afterwards are
// refused. If the collector will not take the last records, Close keeps
// trying until ctx ends, or for the emitter's Timeout when ctx has no
// deadline.
func (e *Emitter) Close(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.cfg.Timeout)
		defer cancel()
	}
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	close(e.stop)
	close(e.queue)
	e.wg.Wait()
	// Everything not handed off is reported before the goodbye, so the final
	// heartbeat's numbers are all accounted for. A collector that is full or
	// restarting right now may take them in a moment.
	pause := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
			return true
		}
	}
	for {
		e.flushDrops(ctx)
		e.mu.Lock()
		left := len(e.unsent) + len(e.notSent)
		e.mu.Unlock()
		if left == 0 {
			break
		}
		if !pause() {
			return fmt.Errorf("%d drop records not delivered: the collector did not take them before the deadline", left)
		}
	}
	final, err := e.heartbeat("final")
	var ev map[string]any
	if err == nil {
		ev, _ = e.stampOpen(ctx, final, true)
	}
	if ev == nil {
		return err
	}
	// The final heartbeat goes last and is waited for, so a clean stop is
	// told apart from a kill.
	for {
		err := e.post(ctx, ev)
		if err == nil {
			return nil
		}
		if !pause() {
			return fmt.Errorf("final heartbeat not sent: %w", err)
		}
	}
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
		return &collectorError{resp.StatusCode, fmt.Sprintf("the collector answered %s: %s", resp.Status, strings.TrimSpace(string(raw)))}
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
