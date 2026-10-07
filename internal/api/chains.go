package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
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

// chains gives a question access to the graph inside one transaction.
type graph struct {
	pack.Reader
	tx     *db.Tx
	tenant string
}

func (g graph) Chain(ctx context.Context, eventID string, asOf time.Time) (map[string]any, error) {
	return chain.Query(ctx, g.tx, g.tenant, eventID, asOf)
}

func (g graph) Owned(ctx context.Context, system string, asOf time.Time) ([]pack.Owned, error) {
	t := contract.FormatSortable(asOf)
	return identity.Owned(ctx, g.tx, g.tenant, system, t, t)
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
		answer, err = q.Answer(r.Context(), graph{Reader: view.NewReader(tx, g.Tenant), tx: tx, tenant: g.Tenant}, params, asOf)
		return err
	})
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	c := q.Consequence()
	respond(w, map[string]any{
		"question":    name,
		"as_of":       asOfText,
		"consequence": map[string]any{"kind": c.Kind, "description": c.Description},
		"answer":      answer,
	})
}
