package ingest

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/otlpjson"
	"github.com/agentsurf/trustgraph/internal/registry"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// SourceID is the source the gateway names itself as in the events it writes.
const SourceID = "audit-ingest"

// Lookup resolves a bearer token to an emitter.
type Lookup interface {
	Lookup(token string) (control.Emitter, bool)
}

// Server is the ingest gateway. It holds no state between requests.
type Server struct {
	Registry *registry.Registry
	Store    objstore.Store
	Auth     Lookup
	Log      *slog.Logger
	// Instance names this process. It is the emitter instance of the refusal
	// records the gateway writes.
	Instance string
	MaxBody  int64
	Now      func() time.Time

	mu  sync.Mutex
	seq map[string]int64 // refusal sequence, per tenant
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Handler serves OTLP over HTTP at /v1/logs and a health check at /healthz.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/logs", s.logs)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "ok\n")
	})
	return mux
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	emitter, known := s.Auth.Lookup(token)
	if !ok || token == "" || !known {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "missing or unknown emitter credential", http.StatusUnauthorized)
		return
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "application/x-protobuf" && mediaType != "application/json" {
		http.Error(w, "content type must be application/x-protobuf or application/json", http.StatusUnsupportedMediaType)
		return
	}
	limit := s.MaxBody
	if limit <= 0 {
		limit = 16 << 20
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, limit)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "body is not valid gzip", http.StatusBadRequest)
			return
		}
		defer zr.Close()
		body = io.LimitReader(zr, limit+1)
	}
	raw, err := io.ReadAll(body)
	if err != nil || int64(len(raw)) > limit {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) || int64(len(raw)) > limit {
			http.Error(w, "request is too large; send smaller batches", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "request body could not be read", http.StatusBadRequest)
		return
	}
	req := &collogspb.ExportLogsServiceRequest{}
	if mediaType == "application/json" {
		req, err = otlpjson.DecodeRequest(raw)
	} else {
		err = proto.Unmarshal(raw, req)
	}
	if err != nil {
		http.Error(w, "body is not an OTLP logs export request", http.StatusBadRequest)
		return
	}

	accepted, rejected, reasons, err := s.accept(r.Context(), emitter, req)
	if errors.Is(err, contract.ErrWrongSigner) {
		// Nothing is stored and nothing is recorded as refused: the events
		// are fine, the sender's key is not the enrolled one. The collector
		// keeps the batch until its key is put right.
		s.Log.Warn("batch refused", "tenant", emitter.Tenant, "emitter", emitter.ID, "error", err)
		http.Error(w, "batch refused: "+err.Error(), http.StatusForbidden)
		return
	}
	if err != nil {
		// Nothing is acknowledged. The collector keeps the batch and resends.
		s.Log.Error("batch not stored", "tenant", emitter.Tenant, "emitter", emitter.ID, "error", err)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "the evidence log is not available; the batch was not stored", http.StatusServiceUnavailable)
		return
	}
	resp := &collogspb.ExportLogsServiceResponse{}
	if rejected > 0 {
		resp.PartialSuccess = &collogspb.ExportLogsPartialSuccess{
			RejectedLogRecords: int64(rejected),
			ErrorMessage:       strings.Join(reasons, "; "),
		}
	}
	var out []byte
	if mediaType == "application/json" {
		out, err = otlpjson.EncodeResponse(resp)
	} else {
		out, err = proto.Marshal(resp)
	}
	if err != nil {
		http.Error(w, "response could not be encoded", http.StatusInternalServerError)
		return
	}
	s.Log.Info("batch stored", "tenant", emitter.Tenant, "emitter", emitter.ID, "accepted", accepted, "rejected", rejected)
	w.Header().Set("Content-Type", mediaType)
	w.Write(out)
}

type refusal struct {
	reason, detail string
}

// classify turns validation problems into a refusal reason.
func classify(probs []registry.Problem) refusal {
	reason := "invalid_core"
	for _, p := range probs {
		switch {
		case p.Path == contract.FieldClass && strings.Contains(p.Message, "not a registered class"):
			reason = "unregistered_class"
		case p.Path == contract.FieldClassVersion && strings.Contains(p.Message, "has no version"):
			reason = "unknown_version"
		}
	}
	if reason == "invalid_core" {
		onlyExtension := len(probs) > 0
		for _, p := range probs {
			if !strings.HasPrefix(p.Path, contract.FieldExtension+".") {
				onlyExtension = false
			}
		}
		if onlyExtension {
			reason = "invalid_extension"
		}
	}
	parts := make([]string, 0, 3)
	for i, p := range probs {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(probs)-3))
			break
		}
		parts = append(parts, p.String())
	}
	return refusal{reason, strings.Join(parts, "; ")}
}

// accept validates every record, writes the valid ones and a refusal record
// for each invalid one, and returns only after everything is stored.
func (s *Server) accept(ctx context.Context, emitter control.Emitter, req *collogspb.ExportLogsServiceRequest) (accepted, rejected int, reasons []string, err error) {
	receipt := contract.FormatTime(s.now())
	// An emitter with an enrolled key must have signed every event it sends.
	var signingKey ed25519.PublicKey
	if emitter.PublicKey != "" {
		raw, err := hex.DecodeString(emitter.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return 0, 0, nil, fmt.Errorf("emitter %s has a damaged enrolled key", emitter.ID)
		}
		signingKey = raw
	}
	byRetention := map[string][][]byte{}
	add := func(ev map[string]any, cls *registry.Class) error {
		line, err := stampLine(ev, cls, receipt)
		if err != nil {
			return err
		}
		byRetention[cls.RetentionClass] = append(byRetention[cls.RetentionClass], line)
		return nil
	}

	for _, rl := range req.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			for _, rec := range sl.GetLogRecords() {
				ev, mapErr := contract.FromOTLP(rl.GetResource(), rec)
				var why refusal
				switch {
				case mapErr != nil:
					why = refusal{"invalid_core", mapErr.Error()}
					ev = map[string]any{contract.FieldClass: rec.GetEventName()}
				default:
					probs := contract.ValidateEmitted(ev, s.Registry)
					if len(probs) == 0 {
						// Sensitive values are encrypted at the collector and
						// must never be stored readable.
						cls, _ := s.Registry.Lookup(ev[contract.FieldClass].(string), int(ev[contract.FieldClassVersion].(float64)))
						probs = contract.RequireRedacted(ev, cls)
					}
					switch t, _ := ev[contract.FieldTenant].(string); {
					case len(probs) > 0:
						why = classify(probs)
					case t != emitter.Tenant:
						why = refusal{"wrong_tenant", "the event names a tenant other than the credential's"}
					case len(signingKey) > 0:
						err := contract.VerifySignature(ev, signingKey)
						if errors.Is(err, contract.ErrWrongSigner) {
							return 0, 0, nil, err
						}
						if err != nil {
							// Signed with the right key, but the event is not
							// what was signed: it was changed on the way.
							why = refusal{"bad_signature", err.Error()}
						}
					}
				}
				if why.reason == "" {
					cls, _ := s.Registry.Lookup(ev[contract.FieldClass].(string), int(ev[contract.FieldClassVersion].(float64)))
					if err := add(ev, cls); err != nil {
						return 0, 0, nil, err
					}
					accepted++
					continue
				}
				rejected++
				if len(reasons) < 5 {
					reasons = append(reasons, why.reason+": "+why.detail)
				}
				record, cls, err := s.refusalEvent(emitter, ev, why)
				if err != nil {
					return 0, 0, nil, err
				}
				if err := add(record, cls); err != nil {
					return 0, 0, nil, err
				}
			}
		}
	}

	if err := writeSegments(ctx, s.Store, emitter.Tenant, byRetention, s.now); err != nil {
		return 0, 0, nil, err
	}
	return accepted, rejected, reasons, nil
}

// writeSegments stores one segment per retention class. All must be stored
// before anything is acknowledged; a resend after a partial write is
// absorbed by the sealer, which drops duplicates by event id.
func writeSegments(ctx context.Context, store objstore.Store, tenant string, byRetention map[string][][]byte, now func() time.Time) error {
	for _, rc := range contract.RetentionClasses {
		lines := byRetention[rc]
		if len(lines) == 0 {
			continue
		}
		data, err := segment.Encode(lines)
		if err != nil {
			return err
		}
		key, err := segment.Key(tenant, rc, contract.NewUUIDv7(now()))
		if err != nil {
			return err
		}
		if err := store.Put(ctx, key, data); err != nil {
			return fmt.Errorf("writing segment %s: %w", key, err)
		}
	}
	return nil
}

// stampLine adds what ingest stamps and returns the event as a segment line.
func stampLine(ev map[string]any, cls *registry.Class, receipt string) ([]byte, error) {
	return stampLineAs(ev, cls, receipt, "observed")
}

// stampLineAs is stampLine for a given source class: observed for what an
// instrumented service saw, attested for what a third party's log says.
func stampLineAs(ev map[string]any, cls *registry.Class, receipt, sourceClass string) ([]byte, error) {
	ev[contract.FieldSourceClass] = sourceClass
	ev[contract.FieldRetentionClass] = cls.RetentionClass
	ev[contract.FieldFailClosed] = cls.FailClosed
	ev[contract.FieldReceiptTime] = receipt
	return contract.Canonicalize(ev)
}

// refusalEvent builds the audit.refusal record that explains the sequence
// hole a refused event leaves. It goes through the generated constructor, so
// the gateway cannot write an unclassified event either.
func (s *Server) refusalEvent(emitter control.Emitter, refused map[string]any, why refusal) (map[string]any, *registry.Class, error) {
	p := audit.AuditRefusalParams{
		Core: audit.Core{
			Principal: []audit.Principal{{Kind: "service", ID: SourceID}},
			Outcome:   "denied",
			Action:    "ingest.refuse",
		},
		EmitterInstance: emitter.Name,
		RefusedClass:    "(none)",
		Reason:          why.reason,
	}
	if inst, _ := refused[contract.FieldEmitterInstance].(string); inst != "" {
		p.EmitterInstance = inst
	}
	if class, _ := refused[contract.FieldClass].(string); class != "" {
		p.RefusedClass = class
	}
	if seq, ok := refused[contract.FieldEmitterSeq].(float64); ok && seq >= 1 && seq == float64(int64(seq)) && seq <= contract.MaxSafeInteger {
		n := int64(seq)
		p.RefusedSeq = &n
	}
	if id, _ := refused[contract.FieldID].(string); id != "" {
		p.RefusedID = &id
	}
	if why.detail != "" {
		detail := why.detail
		if len(detail) > 1000 {
			detail = detail[:1000]
		}
		p.Detail = &detail
	}
	draft, err := audit.AuditRefusal(p)
	if err != nil {
		return nil, nil, err
	}
	ev := draft.Map()
	now := s.now()
	s.mu.Lock()
	if s.seq == nil {
		s.seq = map[string]int64{}
	}
	s.seq[emitter.Tenant]++
	seq := s.seq[emitter.Tenant]
	s.mu.Unlock()
	ev[contract.FieldID] = contract.NewUUIDv7(now)
	ev[contract.FieldTenant] = emitter.Tenant
	ev[contract.FieldSourceID] = SourceID
	// The sequence is per instance and class; one counter per tenant keeps
	// each tenant's log free of holes that belong to another tenant.
	ev[contract.FieldEmitterInstance] = s.Instance + "/" + emitter.Tenant
	ev[contract.FieldEmitterSeq] = seq
	ev[contract.FieldEventTime] = contract.FormatTime(now)

	// Through canonical JSON and back, so the record is checked in exactly
	// the form it will be stored in.
	raw, err := contract.Canonicalize(ev)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := contract.ParseJSON(raw)
	if err != nil {
		return nil, nil, err
	}
	ev = parsed.(map[string]any)
	if probs := contract.ValidateEmitted(ev, s.Registry); len(probs) > 0 {
		return nil, nil, fmt.Errorf("refusal record does not fit the contract: %v", probs)
	}
	cls, _ := s.Registry.Lookup(draft.Class(), draft.ClassVersion())
	return ev, cls, nil
}

// EncodeRequest wraps events in an OTLP export request, one resource per
// event. Senders and tests use it.
func EncodeRequest(events []map[string]any) (*collogspb.ExportLogsServiceRequest, error) {
	return contract.EncodeRequest(events)
}
