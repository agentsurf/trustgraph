package api

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/evidencepack"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/view"
)

// asOfParam reads the as_of parameter. Every chain and question is answered
// as of a time; with none given, as of now.
func (s *Server) asOfParam(w http.ResponseWriter, r *http.Request) (time.Time, string, bool) {
	raw := r.URL.Query().Get("as_of")
	if raw == "" {
		now := s.now()
		return now, contract.FormatTime(now), true
	}
	if !contract.IsTimestamp(raw) {
		refuse(w, http.StatusBadRequest, "bad_request", "as_of must be an RFC 3339 UTC time ending in Z")
		return time.Time{}, "", false
	}
	t, _ := time.Parse(time.RFC3339Nano, raw)
	return t, raw, true
}

// chains returns the chain an event belongs to, as of a time.
func (s *Server) chains(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	for k := range v {
		if k != "event" && k != "as_of" {
			refuse(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown parameter %q", k))
			return
		}
	}
	id := v.Get("event")
	if id == "" {
		refuse(w, http.StatusBadRequest, "bad_request", "a chain is asked for by event: give the id of any event in it")
		return
	}
	asOf, asOfText, ok := s.asOfParam(w, r)
	if !ok {
		return
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{asOf: asOfText, wholeTenant: true})
	if !ok {
		return
	}
	var out map[string]any
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		out, err = chain.Query(r.Context(), tx, g.Tenant, id, asOf)
		return err
	})
	if err != nil {
		s.Log.Error("chain query failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the chain cannot be assembled right now")
		return
	}
	respond(w, out)
}

// question answers a pack's named question, as of a time.
func (s *Server) question(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	q, found := pack.FindQuestion(name)
	if !found {
		refuse(w, http.StatusNotFound, "not_found", fmt.Sprintf("there is no question named %q", name))
		return
	}
	asOf, asOfText, ok := s.asOfParam(w, r)
	if !ok {
		return
	}
	params := map[string]string{}
	for k, vals := range r.URL.Query() {
		if k != "as_of" && len(vals) > 0 {
			params[k] = vals[0]
		}
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{question: name, asOf: asOfText, wholeTenant: true})
	if !ok {
		return
	}
	var answer map[string]any
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		answer, err = q.Answer(r.Context(), view.NewGraph(tx, g.Tenant), params, asOf)
		return err
	})
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	c := q.Consequence()
	body := map[string]any{
		"question":    name,
		"as_of":       asOfText,
		"consequence": map[string]any{"kind": c.Kind, "description": c.Description},
		"answer":      answer,
	}
	if c.Kind != "pack" {
		respond(w, body)
		return
	}
	// A pack is a deliverable: it is signed with the tenant's key and kept,
	// so the same document can be fetched and checked later.
	if s.Signer == nil {
		refuse(w, http.StatusServiceUnavailable, "unavailable", "this service cannot sign packs: it has no access to the tenant's signing key")
		return
	}
	_, doc, err := evidencepack.Seal(r.Context(), s.Signer, s.Evidence, g.Tenant, body)
	if err != nil {
		s.Log.Error("pack not made", "tenant", g.Tenant, "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the pack could not be signed and stored, so it was not made")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(doc)
}

// getPack returns a pack made earlier, exactly as it was made.
func (s *Server) getPack(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if len(r.URL.Query()) > 0 {
		refuse(w, http.StatusBadRequest, "bad_request", "a pack is fetched by its id alone")
		return
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{wholeTenant: true})
	if !ok {
		return
	}
	doc, err := evidencepack.Load(r.Context(), s.Evidence, g.Tenant, id)
	if errors.Is(err, objstore.ErrNotFound) {
		refuse(w, http.StatusNotFound, "not_found", fmt.Sprintf("there is no pack %q", id))
		return
	}
	if err != nil {
		s.Log.Error("pack not read", "tenant", g.Tenant, "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the pack cannot be read right now")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(doc)
}

// coverage returns what the log can see, as of a time: the manifest in
// force, each source's state, and the holes with their reasons.
func (s *Server) coverage(w http.ResponseWriter, r *http.Request) {
	for k := range r.URL.Query() {
		if k != "as_of" {
			refuse(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown parameter %q", k))
			return
		}
	}
	asOf, asOfText, ok := s.asOfParam(w, r)
	if !ok {
		return
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{asOf: asOfText, wholeTenant: true})
	if !ok {
		return
	}
	var out map[string]any
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) error {
		res, err := coverage.Report(r.Context(), tx, g.Tenant, asOf)
		if err == nil {
			out = res.Map()
			out["findings"], err = coverage.FindingsAsOf(r.Context(), tx, g.Tenant, asOf)
		}
		return err
	})
	if err != nil {
		s.Log.Error("coverage failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "coverage cannot be worked out right now")
		return
	}
	respond(w, out)
}
