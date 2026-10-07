package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

type reidentifyRequest struct {
	Event  string `json:"event"`
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// reidentify decrypts one sensitive field of one event. Reading an event
// never does this: it needs its own grant, it is its own event in the log,
// and for the fields a tenant has marked it needs a second person. The
// record is written before the value is returned; if it cannot be written,
// nothing is decrypted.
func (s *Server) reidentify(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	var req reidentifyRequest
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		err = dec.Decode(&req)
	}
	if err != nil || req.Event == "" || req.Field == "" || req.Reason == "" {
		refuse(w, http.StatusBadRequest, "bad_request", "a re-identification names the event, the field and the reason")
		return
	}
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{wholeTenant: true, reidentify: true})
	if !ok {
		return
	}
	if s.ReidentifyKey == nil {
		refuse(w, http.StatusServiceUnavailable, "unavailable", "this service has no access to the tenant's re-identification key")
		return
	}
	var envelope any
	var class string
	var twoPerson bool
	var approver, pending string
	err = s.DB.TenantTx(r.Context(), g.Tenant, func(tx *db.Tx) error {
		var body string
		err := tx.QueryRow(r.Context(), `select class, body from events_idx where tenant_id = ? and id = ?`, g.Tenant, req.Event).Scan(&class, &body)
		if err != nil {
			return err
		}
		v, err := contract.ParseJSON([]byte(body))
		if err != nil {
			return err
		}
		ext, _ := v.(map[string]any)[contract.FieldExtension].(map[string]any)
		envelope = ext[req.Field]
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		refuse(w, http.StatusNotFound, "not_found", fmt.Sprintf("there is no event %q", req.Event))
		return
	}
	if err == nil && !contract.IsEnvelope(envelope) {
		refuse(w, http.StatusBadRequest, "not_encrypted", fmt.Sprintf("field %q of that event is not an encrypted field", req.Field))
		return
	}
	if err == nil {
		err = s.DB.ControlTx(r.Context(), func(tx *db.Tx) error {
			var n int
			if err := tx.QueryRow(r.Context(), `select count(*) from two_person_fields where tenant_id = ? and class = ? and field = ?`, g.Tenant, class, req.Field).Scan(&n); err != nil || n == 0 {
				return err
			}
			twoPerson = true
			// Approved already, for this person, event and field?
			err := tx.QueryRow(r.Context(), `select coalesce(approved_by, ''), id from reidentify_requests
				where tenant_id = ? and event_id = ? and field = ? and requested_by = ? order by requested_at desc limit 1`,
				g.Tenant, req.Event, req.Field, g.Grantee).Scan(&approver, &pending)
			if errors.Is(err, sql.ErrNoRows) {
				pending = "rid_" + contract.NewUUIDv7(s.now())[:18]
				_, err = tx.Exec(r.Context(), `insert into reidentify_requests (id, tenant_id, event_id, field, reason, requested_by, requested_at) values (?, ?, ?, ?, ?, ?, ?)`,
					pending, g.Tenant, req.Event, req.Field, req.Reason, g.Grantee, contract.FormatSortable(s.now()))
			}
			return err
		})
	}
	if err != nil {
		s.Log.Error("re-identification failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the field cannot be looked up right now")
		return
	}
	if twoPerson && approver == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		body, _ := contract.Canonicalize(map[string]any{
			"status": "pending", "request": pending,
			"needs": "a second person with a re-identification grant must approve this request before the field is decrypted",
		})
		w.Write(append(body, '\n'))
		return
	}
	pub, priv, err := s.ReidentifyKey(g.Tenant)
	if err != nil {
		s.Log.Error("re-identification key not available", "tenant", g.Tenant, "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the tenant's re-identification key cannot be read")
		return
	}
	value, err := redact.Open(pub, priv, envelope)
	if err != nil {
		refuse(w, http.StatusUnprocessableEntity, "not_decryptable", "the field could not be decrypted with the tenant's key")
		return
	}
	p := audit.AuditReidentifyParams{
		Core:    audit.Core{Principal: principalOf(g), Outcome: "allowed", Resource: req.Event, Authority: g.ID},
		EventID: req.Event, Field: req.Field, Reason: req.Reason,
	}
	if approver != "" {
		p.Approver = &approver
	}
	draft, err := audit.AuditReidentify(p)
	if err == nil {
		err = s.Recorder.Record(r.Context(), g.Tenant, draft)
	}
	if err != nil {
		s.Log.Error("re-identification not served: it could not be recorded", "tenant", g.Tenant, "error", err)
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusServiceUnavailable, "not_recorded", "the re-identification could not be recorded, so the field was not decrypted")
		return
	}
	out := map[string]any{"event": req.Event, "field": req.Field, "value": value, "decrypted_by": g.Grantee}
	if approver != "" {
		out["approved_by"] = approver
	}
	respond(w, out)
}

// approveReidentify is the second person: someone else, with their own
// re-identification grant, approving a pending request.
func (s *Server) approveReidentify(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{wholeTenant: true, reidentify: true})
	if !ok {
		return
	}
	status, reason, message := http.StatusOK, "", ""
	err := s.DB.ControlTx(r.Context(), func(tx *db.Tx) error {
		var requester, approved string
		err := tx.QueryRow(r.Context(), `select requested_by, coalesce(approved_by, '') from reidentify_requests where tenant_id = ? and id = ?`, g.Tenant, id).Scan(&requester, &approved)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			status, reason, message = http.StatusNotFound, "not_found", fmt.Sprintf("there is no request %q", id)
			return nil
		case err != nil:
			return err
		case requester == g.Grantee:
			status, reason, message = http.StatusForbidden, "same_person", "the second person must be someone other than the one who asked"
			return nil
		case approved != "":
			status, reason, message = http.StatusConflict, "already_approved", "that request was already approved by "+approved
			return nil
		}
		_, err = tx.Exec(r.Context(), `update reidentify_requests set approved_by = ?, approved_at = ? where id = ?`, g.Grantee, contract.FormatSortable(s.now()), id)
		return err
	})
	if err != nil {
		s.Log.Error("approval failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the request cannot be approved right now")
		return
	}
	if reason != "" {
		refuse(w, status, reason, message)
		return
	}
	respond(w, map[string]any{"status": "approved", "request": id, "approved_by": g.Grantee})
}
