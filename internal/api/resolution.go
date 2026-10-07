package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// resolution says who an identifier named at a moment, as known at a time,
// and shows every binding ever asserted for it.
func (s *Server) resolution(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	for k := range v {
		if k != "system" && k != "identifier" && k != "at" && k != "as_of" {
			refuse(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown parameter %q", k))
			return
		}
	}
	identifier := v.Get("identifier")
	if identifier == "" {
		refuse(w, http.StatusBadRequest, "bad_request", "give the identifier to resolve")
		return
	}
	asOf, asOfText, ok := s.asOfParam(w, r)
	if !ok {
		return
	}
	at := asOfText
	if raw := v.Get("at"); raw != "" {
		if !contract.IsTimestamp(raw) {
			refuse(w, http.StatusBadRequest, "bad_request", "at must be an RFC 3339 UTC time ending in Z")
			return
		}
		at = raw
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{asOf: asOfText, wholeTenant: true})
	if !ok {
		return
	}
	out := map[string]any{"identifier": identifier, "at": at, "as_of": asOfText}
	if sys := v.Get("system"); sys != "" {
		out["system"] = sys
	}
	err := s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) error {
		atS, asOfS := contract.SortableTime(at), contract.FormatSortable(asOf)
		ent, err := identity.Resolve(r.Context(), tx, g.Tenant, v.Get("system"), identifier, atS, asOfS)
		if err != nil {
			return err
		}
		if ent != nil {
			m := ent.Map()
			if m["active"], err = identity.Active(r.Context(), tx, g.Tenant, ent.ID, atS, asOfS); err != nil {
				return err
			}
			owned := pack.Owned{Entity: ent.ID}
			if err := identity.OwnerOf(r.Context(), tx, g.Tenant, &owned, atS, asOfS); err != nil {
				return err
			}
			if owned.OwnerRaw != "" {
				owner := map[string]any{"named": owned.OwnerRaw, "active": owned.OwnerActive}
				if owned.Owner != nil {
					owner["entity"] = owned.Owner.ID
				}
				m["owner"] = owner
			}
			out["resolved"] = m
		}
		rows, err := identity.History(r.Context(), tx, g.Tenant, v.Get("system"), identifier)
		history := []any{}
		for _, row := range rows {
			history = append(history, row.Map())
		}
		out["history"] = history
		return err
	})
	if err != nil {
		s.Log.Error("resolution failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the identifier cannot be resolved right now")
		return
	}
	respond(w, out)
}

type overrideRequest struct {
	Entity     string `json:"entity"`
	System     string `json:"system"`
	Identifier string `json:"identifier"`
	Relation   string `json:"relation"`
	Reason     string `json:"reason"`
	ValidFrom  string `json:"valid_from"`
	ValidTo    string `json:"valid_to"`
	Supersedes string `json:"supersedes"`
}

// override binds an identifier to an entity by an operator's decision. The
// decision is written to the evidence log as resolution.override, and only
// that: the alias appears when the event has been sealed and indexed, like
// any other. If the event cannot be stored, nothing changes.
func (s *Server) override(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	var req overrideRequest
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		err = dec.Decode(&req)
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", "the override must be a JSON object with entity, system, identifier, relation and reason: "+err.Error())
		return
	}
	if req.Relation == "" {
		req.Relation = pack.SameAs
	}
	// What is wrong with the request is said before anything is recorded.
	switch {
	case req.Entity == "" || req.System == "" || req.Identifier == "":
		err = errors.New("an override names the entity, the system and the identifier")
	case req.Reason == "":
		err = errors.New("an override needs a reason")
	case req.Relation != pack.SameAs && req.Relation != pack.OwnedBy:
		err = fmt.Errorf("relation must be %s or %s", pack.SameAs, pack.OwnedBy)
	case req.ValidFrom != "" && !contract.IsTimestamp(req.ValidFrom), req.ValidTo != "" && !contract.IsTimestamp(req.ValidTo):
		err = errors.New("valid_from and valid_to must be RFC 3339 UTC times ending in Z")
	case req.ValidFrom != "" && req.ValidTo != "" && contract.SortableTime(req.ValidFrom) >= contract.SortableTime(req.ValidTo):
		err = errors.New("the binding ends before it starts")
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{wholeTenant: true, operator: true})
	if !ok {
		return
	}
	draft, err := audit.ResolutionOverride(audit.ResolutionOverrideParams{
		Core:     audit.Core{Principal: principalOf(g), Outcome: "succeeded", Resource: req.Entity, Authority: g.ID},
		EntityID: req.Entity, System: req.System, ExternalID: req.Identifier, Relation: req.Relation, Reason: req.Reason,
		ValidFrom: opt(req.ValidFrom), ValidTo: opt(req.ValidTo), Supersedes: opt(req.Supersedes),
	})
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var known bool
	var replaced *identity.Row
	err = s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) (err error) {
		if known, err = identity.Exists(r.Context(), tx, g.Tenant, req.Entity); err != nil || req.Supersedes == "" {
			return err
		}
		replaced, err = identity.Find(r.Context(), tx, g.Tenant, req.Supersedes)
		return err
	})
	supersedesKnown := req.Supersedes == "" || replaced != nil
	switch {
	case err != nil:
		s.Log.Error("override check failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the override cannot be checked right now")
		return
	case !known:
		refuse(w, http.StatusNotFound, "not_found", fmt.Sprintf("there is no entity %q", req.Entity))
		return
	case !supersedesKnown:
		refuse(w, http.StatusNotFound, "not_found", fmt.Sprintf("there is no alias %q to supersede", req.Supersedes))
		return
	case replaced != nil && (replaced.System != req.System || replaced.ExternalID != req.Identifier || replaced.Relation != req.Relation):
		// An override replaces a binding of the same identifier. It cannot
		// reach across and remove something else.
		refuse(w, http.StatusConflict, "different_binding", fmt.Sprintf("alias %s binds %s %q (%s), not %s %q (%s); an override supersedes a binding of the same identifier",
			replaced.ID, replaced.System, replaced.ExternalID, replaced.Relation, req.System, req.Identifier, req.Relation))
		return
	}
	if err := s.Recorder.Record(r.Context(), g.Tenant, draft); err != nil {
		s.Log.Error("override not made: it could not be recorded", "tenant", g.Tenant, "grant", g.ID, "error", err)
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusServiceUnavailable, "not_recorded", "the override could not be recorded, so nothing was changed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	body, _ := contract.Canonicalize(map[string]any{
		"recorded": true, "class": "resolution.override",
		"takes_effect": "when the event has been sealed and indexed",
	})
	w.Write(append(body, '\n'))
}
