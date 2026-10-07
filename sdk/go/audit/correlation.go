package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Names of the correlation convention. See docs/spec/correlation.md.
const (
	HeaderTraceparent = "traceparent"
	HeaderBaggage     = "baggage"
	HeaderChainID     = "audit-chain-id"
	BaggageChainID    = "audit.chain_id"
)

// Correlation ties an event to the request it was part of and to the chain
// of work it belongs to.
type Correlation struct {
	TraceID string // W3C trace id, 32 hex digits
	SpanID  string // W3C span id, 16 hex digits
	ChainID string // the governance chain id, a UUIDv7
	// RequestID is the id passed into an integration call. Set it with
	// ForCall when the event records such a call.
	RequestID string
}

var (
	traceparentRe = regexp.MustCompile(`^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
	uuidV7Re      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// NewChain starts a chain where the work begins: a new chain id and a new
// trace.
func NewChain() Correlation {
	return Correlation{TraceID: randomHex(16), SpanID: randomHex(8), ChainID: newUUIDv7(time.Now())}
}

// CorrelationFromHeaders reads the trace context and chain id a caller sent.
// A hop that receives no chain id starts a new one.
func CorrelationFromHeaders(h http.Header) Correlation {
	var c Correlation
	if m := traceparentRe.FindStringSubmatch(strings.TrimSpace(h.Get(HeaderTraceparent))); m != nil && m[1] != strings.Repeat("0", 32) {
		c.TraceID, c.SpanID = m[1], m[2]
	}
	chain := strings.TrimSpace(h.Get(HeaderChainID))
	if chain == "" {
		for _, member := range strings.Split(h.Get(HeaderBaggage), ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(member), "=")
			if strings.TrimSpace(k) == BaggageChainID {
				chain = strings.TrimSpace(strings.SplitN(v, ";", 2)[0])
			}
		}
	}
	if uuidV7Re.MatchString(chain) {
		c.ChainID = chain
	} else {
		c.ChainID = newUUIDv7(time.Now())
	}
	if c.TraceID == "" {
		c.TraceID, c.SpanID = randomHex(16), randomHex(8)
	}
	return c
}

// ChildSpan returns the correlation for a unit of work inside this one: the
// same trace and chain, with a new span.
func (c Correlation) ChildSpan() Correlation {
	c.SpanID = randomHex(8)
	c.RequestID = ""
	return c
}

// ForCall returns the correlation for one call to an external system. Its
// RequestID is what to pass as that system's request id or idempotency key:
// it is unique per call and carries the chain id, so a vendor log that
// echoes it can be joined exactly.
func (c Correlation) ForCall() Correlation {
	c = c.ChildSpan()
	c.RequestID = c.ChainID + "." + c.SpanID
	return c
}

// Inject writes the trace context and chain id onto an outgoing request, in
// both places the convention names.
func (c Correlation) Inject(h http.Header) {
	if c.TraceID != "" && c.SpanID != "" {
		h.Set(HeaderTraceparent, "00-"+c.TraceID+"-"+c.SpanID+"-01")
	}
	if c.ChainID == "" {
		return
	}
	h.Set(HeaderChainID, c.ChainID)
	var kept []string
	for _, member := range strings.Split(h.Get(HeaderBaggage), ",") {
		member = strings.TrimSpace(member)
		if k, _, _ := strings.Cut(member, "="); member != "" && strings.TrimSpace(k) != BaggageChainID {
			kept = append(kept, member)
		}
	}
	h.Set(HeaderBaggage, strings.Join(append(kept, BaggageChainID+"="+c.ChainID), ","))
}

func (c Correlation) fields() map[string]any {
	m := map[string]any{}
	if c.TraceID != "" {
		m["trace_id"] = c.TraceID
	}
	if c.SpanID != "" {
		m["span_id"] = c.SpanID
	}
	if c.ChainID != "" {
		m["chain_id"] = c.ChainID
	}
	if c.RequestID != "" {
		m["request_id"] = c.RequestID
	}
	return m
}

type correlationKey struct{}

// WithCorrelation returns a context whose emitted events carry c.
func WithCorrelation(ctx context.Context, c Correlation) context.Context {
	return context.WithValue(ctx, correlationKey{}, c)
}

// CorrelationFrom returns the correlation carried by a context.
func CorrelationFrom(ctx context.Context) (Correlation, bool) {
	c, ok := ctx.Value(correlationKey{}).(Correlation)
	return c, ok
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func newUUIDv7(t time.Time) string {
	var b [16]byte
	ms := uint64(t.UnixMilli())
	b[0], b[1], b[2] = byte(ms>>40), byte(ms>>32), byte(ms>>24)
	b[3], b[4], b[5] = byte(ms>>16), byte(ms>>8), byte(ms)
	if _, err := rand.Read(b[6:]); err != nil {
		panic("no randomness: " + err.Error())
	}
	b[6] = 0x70 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
