// Package api serves reads of the audit log. Reading is itself an
// authorised, audited act: every request needs a scoped, time-boxed grant,
// and every request is recorded in the tenant's own log before any result is
// returned. If the record cannot be kept, the read is not served.
package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/evidencepack"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/registry"
	"github.com/agentsurf/trustgraph/internal/view"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// Recorder keeps the service's own events. Record returns only once they are
// stored.
type Recorder interface {
	Record(ctx context.Context, tenant string, drafts ...audit.Draft) error
}

// Server is the read API.
type Server struct {
	DB       *db.DB
	Evidence objstore.Store
	Recorder Recorder
	// Signer signs evidence packs with the tenant's key. Without one, a
	// question whose answer is a pack is refused.
	Signer evidencepack.Signer
	// Registry is the class registry: which classes map to OCSF, and which
	// of their fields are sensitive.
	Registry *registry.Registry
	// ReidentifyKey returns a tenant's re-identification key pair. Without
	// it, no sensitive field can be decrypted here.
	ReidentifyKey func(tenant string) (pub, priv *[redact.KeySize]byte, err error)
	Log           *slog.Logger
	Now           func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Handler serves the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/events", s.listEvents)
	mux.HandleFunc("GET /v1/events/{id}", s.getEvent)
	mux.HandleFunc("GET /v1/export", s.export)
	mux.HandleFunc("GET /v1/chains", s.chains)
	mux.HandleFunc("GET /v1/questions/{name}", s.question)
	mux.HandleFunc("GET /v1/coverage", s.coverage)
	mux.HandleFunc("GET /v1/packs/{id}", s.getPack)
	mux.HandleFunc("GET /v1/resolution", s.resolution)
	mux.HandleFunc("POST /v1/resolution/overrides", s.override)
	mux.HandleFunc("GET /ui/chain", s.chainPage)
	mux.HandleFunc("GET /ui/coverage", s.coveragePage)
	mux.HandleFunc("POST /v1/reidentify", s.reidentify)
	mux.HandleFunc("POST /v1/reidentify/{id}/approve", s.approveReidentify)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintln(w, "ok")
	})
	return mux
}

// refuse answers with a JSON error. reason is a short fixed word a client
// can act on; message says what happened in a sentence.
func refuse(w http.ResponseWriter, status int, reason, message string) {
	body, _ := contract.Canonicalize(map[string]any{"error": message, "reason": reason})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(append(body, '\n'))
}

func respond(w http.ResponseWriter, v map[string]any) {
	body, err := contract.Canonicalize(v)
	if err != nil {
		refuse(w, http.StatusInternalServerError, "internal", "the answer could not be encoded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(append(body, '\n'))
}

func principalOf(g access.Grant) []audit.Principal {
	kind, id := "human", g.Grantee
	if rest, ok := strings.CutPrefix(id, "service:"); ok {
		kind, id = "service", rest
	}
	return []audit.Principal{{Kind: kind, ID: id}}
}

// authorize checks the grant and the scope and records the read. It returns
// ok false after answering, when the request must go no further.
//
// The order matters: the read is recorded before any data is looked at, and
// a refusal is recorded too.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, q access.Query, extra ...audit.Draft) (access.Grant, access.Narrowed, bool) {
	return s.authorizeWith(w, r, q, readOptions{}, extra...)
}

// readOptions describe a read that is more than a lookup.
type readOptions struct {
	// question names the question asked, and asOf its as-of time; both are
	// written into the record of the read.
	question string
	asOf     string
	// wholeTenant is set for reads that cross services, such as a chain. A
	// grant limited to some sources or classes cannot make them.
	wholeTenant bool
	// operator is set for a change an operator makes. Only an operator
	// grant may make it.
	operator bool
	// reidentify is set for decrypting a sensitive field. Only a
	// re-identification grant may do it; a read grant, however wide, may not.
	reidentify bool
}

func (s *Server) authorizeWith(w http.ResponseWriter, r *http.Request, q access.Query, o readOptions, extra ...audit.Draft) (access.Grant, access.Narrowed, bool) {
	token, isBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !isBearer || token == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuse(w, http.StatusUnauthorized, "no_grant", "a read needs a read grant: send it as a bearer token")
		return access.Grant{}, access.Narrowed{}, false
	}
	g, err := access.Lookup(r.Context(), s.DB, token)
	if errors.Is(err, access.ErrUnknown) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuse(w, http.StatusUnauthorized, "no_grant", "that read grant is not known")
		return g, access.Narrowed{}, false
	}
	if err != nil {
		s.Log.Error("grant lookup failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "read grants cannot be checked right now")
		return g, access.Narrowed{}, false
	}

	asked := r.URL.Path
	if r.URL.RawQuery != "" {
		asked += "?" + r.URL.RawQuery
	}
	record := func(outcome string, more ...audit.Draft) error {
		p := audit.AuditQueryParams{
			Core:  audit.Core{Principal: principalOf(g), Outcome: outcome, Resource: "events", Authority: g.ID},
			Query: asked, Scope: g.Scope.Map(),
		}
		if o.question != "" {
			p.Question = &o.question
		}
		if o.asOf != "" {
			p.AsOf = &o.asOf
		}
		d, err := audit.AuditQuery(p)
		if err != nil {
			return err
		}
		return s.Recorder.Record(r.Context(), g.Tenant, append([]audit.Draft{d}, more...)...)
	}
	deny := func(reason string, why error) {
		// The refusal is itself recorded. If that fails the read is still refused.
		if err := record("denied"); err != nil {
			s.Log.Error("a refused read could not be recorded", "tenant", g.Tenant, "grant", g.ID, "error", err)
		}
		refuse(w, http.StatusForbidden, reason, why.Error())
	}

	if err := g.Check(s.now()); err != nil {
		reason := "expired"
		switch {
		case errors.Is(err, access.ErrRevoked):
			reason = "revoked"
		case errors.Is(err, access.ErrNotYet):
			reason = "not_yet_valid"
		}
		deny(reason, err)
		return g, access.Narrowed{}, false
	}
	if o.reidentify && g.Kind != access.KindReidentify {
		deny("not_reidentify_grant", errors.New("decrypting a sensitive field needs its own re-identification grant; a read grant does not cover it"))
		return g, access.Narrowed{}, false
	}
	if o.operator && g.Kind != access.KindOperator {
		deny("not_operator", errors.New("only an operator grant may change how identifiers resolve"))
		return g, access.Narrowed{}, false
	}
	n, err := g.Scope.Narrow(q)
	if err == nil && o.wholeTenant && (len(g.Scope.Sources) > 0 || len(g.Scope.Classes) > 0) {
		err = fmt.Errorf("%w: a chain crosses services, and this grant covers only some sources or classes", access.ErrScope)
	}
	if errors.Is(err, access.ErrScope) {
		deny("out_of_scope", err)
		return g, n, false
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", err.Error())
		return g, n, false
	}

	if g.Kind == access.KindStaff {
		// The service's own staff: shown to the tenant without their asking.
		d, err := audit.AuditStaffAccess(audit.AuditStaffAccessParams{
			Core:   audit.Core{Principal: principalOf(g), Outcome: "allowed", Resource: "events", Authority: g.ID},
			Scope:  g.Scope.Map(),
			Reason: g.Reason,
		})
		if err != nil {
			refuse(w, http.StatusInternalServerError, "internal", "the staff access record could not be built")
			return g, n, false
		}
		extra = append(extra, d)
	}
	if err := record("allowed", extra...); err != nil {
		s.Log.Error("read not served: it could not be recorded", "tenant", g.Tenant, "grant", g.ID, "error", err)
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusServiceUnavailable, "not_recorded", "this read could not be recorded, so it was not served")
		return g, n, false
	}
	return g, n, true
}

func queryOf(r *http.Request) access.Query {
	v := r.URL.Query()
	return access.Query{
		Principal: v.Get("principal"), Resource: v.Get("resource"), Class: v.Get("class"),
		Source: v.Get("source"), From: v.Get("from"), To: v.Get("to"),
	}
}

// row is one indexed event.
type row struct {
	body       string
	segment    string
	line       int64
	ingestSeq  int64
	leafHash   string
	checkpoint int64
	receipt    string
	id         string
}

// event renders a row as the event with its position in the evidence log.
func (r row) event() (map[string]any, error) {
	v, err := contract.ParseJSON([]byte(r.body))
	ev, _ := v.(map[string]any)
	if err != nil || ev == nil {
		return nil, errors.New("indexed event is damaged")
	}
	ev[contract.FieldIngestSeq] = r.ingestSeq
	ev[contract.FieldSegment] = r.segment
	ev[contract.FieldLeafHash] = r.leafHash
	return ev, nil
}

const rowColumns = `e.body, e.segment_key, e.line, e.ingest_seq, e.leaf_hash, e.checkpoint_seq, e.receipt_time, e.id`

// where builds the filter for a narrowed query. Every query is bound to the
// tenant here as well as by the transaction.
func where(tenant string, n access.Narrowed) (string, []any) {
	clauses := []string{"e.tenant_id = ?"}
	args := []any{tenant}
	in := func(column string, one string, many []string) {
		switch {
		case one != "":
			clauses = append(clauses, column+" = ?")
			args = append(args, one)
		case len(many) > 0:
			marks := strings.TrimSuffix(strings.Repeat("?, ", len(many)), ", ")
			clauses = append(clauses, column+" in ("+marks+")")
			for _, m := range many {
				args = append(args, m)
			}
		}
	}
	in("e.class", n.Class, n.Classes)
	in("e.source_id", n.Source, n.Sources)
	if n.Resource != "" {
		clauses = append(clauses, "e.resource_raw = ?")
		args = append(args, n.Resource)
	}
	if n.From != "" {
		clauses = append(clauses, "e.receipt_time >= ?")
		args = append(args, contract.SortableTime(n.From))
	}
	if n.To != "" {
		clauses = append(clauses, "e.receipt_time < ?")
		args = append(args, contract.SortableTime(n.To))
	}
	if n.Principal != "" {
		clauses = append(clauses, "exists (select 1 from event_principals p where p.tenant_id = e.tenant_id and p.event_id = e.id and p.principal = ?)")
		args = append(args, n.Principal)
	}
	return strings.Join(clauses, " and "), args
}

func scanRows(ctx context.Context, tx *db.Tx, query string, args ...any) ([]row, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.body, &r.segment, &r.line, &r.ingestSeq, &r.leafHash, &r.checkpoint, &r.receipt, &r.id); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const maxLimit = 1000

// listEvents is the point lookup: by principal, resource, class, source and
// receipt time, in the order the events were sealed.
func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	for k := range v {
		switch k {
		case "principal", "resource", "class", "source", "from", "to", "limit", "cursor":
		default:
			refuse(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown parameter %q", k))
			return
		}
	}
	limit := 100
	if raw := v.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxLimit {
			refuse(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("limit must be between 1 and %d", maxLimit))
			return
		}
		limit = n
	}
	// Events are returned in the order they were sealed, which a cursor
	// names by the last ingest sequence number already seen.
	var after int64
	if raw := v.Get("cursor"); raw != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(raw)
		n, perr := strconv.ParseInt(strings.TrimPrefix(string(decoded), "seq:"), 10, 64)
		if err != nil || perr != nil || !strings.HasPrefix(string(decoded), "seq:") || n < 1 {
			refuse(w, http.StatusBadRequest, "bad_request", "cursor is not one this service gave out")
			return
		}
		after = n
	}
	g, n, ok := s.authorize(w, r, queryOf(r))
	if !ok {
		return
	}

	var found []row
	var watermark int64
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		if watermark, err = view.Watermark(r.Context(), tx, g.Tenant); err != nil {
			return err
		}
		cond, args := where(g.Tenant, n)
		if after > 0 {
			cond += " and e.ingest_seq > ?"
			args = append(args, after)
		}
		found, err = scanRows(r.Context(), tx, `select `+rowColumns+` from events_idx e where `+cond+` order by e.ingest_seq limit ?`, append(args, limit+1)...)
		return err
	})
	if err != nil {
		s.Log.Error("query failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the index cannot be read right now")
		return
	}
	out := map[string]any{"watermark": map[string]any{"checkpoint_seq": watermark}}
	if len(found) > limit {
		last := found[limit-1]
		out["next"] = base64.RawURLEncoding.EncodeToString([]byte("seq:" + strconv.FormatInt(last.ingestSeq, 10)))
		found = found[:limit]
	}
	events := make([]any, 0, len(found))
	for _, row := range found {
		ev, err := row.event()
		if err != nil {
			refuse(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		events = append(events, ev)
	}
	out["events"] = events
	out["count"] = len(events)
	respond(w, out)
}

// getEvent returns one event by id, with its inclusion proof on request.
func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g, n, ok := s.authorize(w, r, access.Query{})
	if !ok {
		return
	}
	var found []row
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		// The grant's scope applies to a lookup by id too.
		cond, args := where(g.Tenant, n)
		found, err = scanRows(r.Context(), tx, `select `+rowColumns+` from events_idx e where `+cond+` and e.id = ?`, append(args, id)...)
		return err
	})
	if err != nil {
		s.Log.Error("query failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the index cannot be read right now")
		return
	}
	if len(found) == 0 {
		// The same answer whether the event does not exist or is outside
		// the grant, so nothing is learned from the difference.
		refuse(w, http.StatusNotFound, "not_found", "no such event within this grant")
		return
	}
	ev, err := found[0].event()
	if err != nil {
		refuse(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	out := map[string]any{"event": ev}
	if r.URL.Query().Get("proof") == "1" {
		p, err := prove(r.Context(), s.Evidence, g.Tenant, found[0], map[int64][]byte{})
		if err != nil {
			s.Log.Error("proof failed", "event", id, "error", err)
			refuse(w, http.StatusServiceUnavailable, "unavailable", "the proof cannot be built right now")
			return
		}
		out["line"] = found[0].body
		out["proof"] = p.proof
		out["checkpoint"] = string(p.checkpoint)
	}
	respond(w, out)
}
