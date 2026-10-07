package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/ocsf"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/internal/view"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// ExportVersion is the format version written into every export.
const ExportVersion = 1

type proved struct {
	proof      map[string]any
	checkpoint []byte
}

// prove builds the inclusion proof of one indexed event: the path from its
// line to the root of its segment's hash tree, and the signed checkpoint
// that holds that root. segments caches decoded leaves for a run.
func prove(ctx context.Context, evidence objstore.Store, tenant string, r row, checkpoints map[int64][]byte) (proved, error) {
	data, err := evidence.Get(ctx, r.segment)
	if err != nil {
		return proved{}, err
	}
	lines, err := segment.Decode(data)
	if err != nil {
		return proved{}, err
	}
	if r.line < 1 || int(r.line) > len(lines) || string(lines[r.line-1]) != r.body {
		return proved{}, errors.New("the index and the evidence log disagree about this event")
	}
	leaves := make([]segment.Hash, len(lines))
	for i, l := range lines {
		leaves[i] = segment.LeafHash(l)
	}
	path, err := segment.InclusionProof(leaves, int(r.line-1))
	if err != nil {
		return proved{}, err
	}
	hexPath := make([]any, len(path))
	for i, h := range path {
		hexPath[i] = h.String()
	}
	cp, ok := checkpoints[r.checkpoint]
	if !ok {
		if cp, err = evidence.Get(ctx, segment.CheckpointKey(tenant, r.checkpoint)); err != nil {
			return proved{}, err
		}
		if _, err := seal.ParseCheckpoint(cp); err != nil {
			return proved{}, err
		}
		checkpoints[r.checkpoint] = cp
	}
	return proved{
		proof: map[string]any{
			"segment": r.segment, "line": r.line, "tree_size": int64(len(lines)),
			"path": hexPath, "checkpoint_seq": r.checkpoint,
		},
		checkpoint: cp,
	}, nil
}

// export streams matching events as lines of JSON. With proofs, each event
// carries its inclusion proof and the export carries the signed checkpoints,
// so audit-verify can check the file with nothing but the public key.
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	for k := range v {
		switch k {
		case "principal", "resource", "class", "source", "from", "to", "proofs", "format":
		default:
			refuse(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown parameter %q", k))
			return
		}
	}
	withProofs := v.Get("proofs") != "0"
	format := v.Get("format")
	switch format {
	case "":
		format = "jsonl"
	case "jsonl":
	case "ocsf":
		// For a SIEM. The proofs stay with the JSON export.
		withProofs = false
		if s.Registry == nil {
			refuse(w, http.StatusServiceUnavailable, "unavailable", "this service has no class registry to map from")
			return
		}
	default:
		refuse(w, http.StatusBadRequest, "bad_request", "format must be jsonl or ocsf")
		return
	}
	// An export leaves the service, which is its own kind of record.
	g, n, ok := s.authorizeExport(w, r, queryOf(r), withProofs, format)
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
		found, err = scanRows(r.Context(), tx, `select `+rowColumns+` from events_idx e where `+cond+` order by e.ingest_seq`, args...)
		return err
	})
	if err != nil {
		s.Log.Error("export failed", "error", err)
		refuse(w, http.StatusServiceUnavailable, "unavailable", "the index cannot be read right now")
		return
	}
	if format == "ocsf" {
		s.exportOCSF(w, found)
		return
	}
	// Build everything before the first byte is sent, so a failure is an
	// error answer and never a file that stops halfway.
	var out [][]byte
	line := func(m map[string]any) error {
		raw, err := contract.Canonicalize(m)
		out = append(out, raw)
		return err
	}
	head := map[string]any{"export": map[string]any{
		"version": ExportVersion, "tenant": g.Tenant, "as_of": contract.FormatTime(s.now()),
		"watermark": map[string]any{"checkpoint_seq": watermark}, "scope": g.Scope.Map(),
		"query": r.URL.RawQuery, "proofs": withProofs,
	}}
	if err := line(head); err != nil {
		refuse(w, http.StatusInternalServerError, "internal", "the export could not be encoded")
		return
	}
	checkpoints := map[int64][]byte{}
	sent := map[int64]bool{}
	for _, row := range found {
		entry := map[string]any{"line": row.body}
		if withProofs {
			p, err := prove(r.Context(), s.Evidence, g.Tenant, row, checkpoints)
			if err != nil {
				s.Log.Error("proof failed", "event", row.id, "error", err)
				refuse(w, http.StatusServiceUnavailable, "unavailable", "a proof cannot be built right now")
				return
			}
			if !sent[row.checkpoint] {
				sent[row.checkpoint] = true
				if err := line(map[string]any{"checkpoint": string(p.checkpoint)}); err != nil {
					refuse(w, http.StatusInternalServerError, "internal", "the export could not be encoded")
					return
				}
			}
			entry["proof"] = p.proof
		}
		if err := line(entry); err != nil {
			refuse(w, http.StatusInternalServerError, "internal", "the export could not be encoded")
			return
		}
	}
	if err := line(map[string]any{"end": map[string]any{"events": len(found)}}); err != nil {
		refuse(w, http.StatusInternalServerError, "internal", "the export could not be encoded")
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	for _, l := range out {
		w.Write(append(l, '\n'))
	}
}

// authorizeExport is authorize with an audit.export record beside the
// audit.query one.
// exportOCSF writes one OCSF object per line, for the classes the registry
// maps. A class with no OCSF mapping is left out; the JSON export has it.
func (s *Server) exportOCSF(w http.ResponseWriter, found []row) {
	var out [][]byte
	for _, row := range found {
		v, err := contract.ParseJSON([]byte(row.body))
		ev, _ := v.(map[string]any)
		if err != nil || ev == nil {
			refuse(w, http.StatusInternalServerError, "internal", "an indexed event is damaged")
			return
		}
		name, _ := ev[contract.FieldClass].(string)
		version, _ := ev[contract.FieldClassVersion].(float64)
		c, ok := s.Registry.Lookup(name, int(version))
		if !ok || !ocsf.Mapped(c.OCSF) {
			continue
		}
		o, err := ocsf.Map(ev, c.OCSF)
		if err == nil {
			var raw []byte
			if raw, err = contract.Canonicalize(o); err == nil {
				out = append(out, raw)
			}
		}
		if err != nil {
			s.Log.Error("OCSF mapping failed", "event", row.id, "error", err)
			refuse(w, http.StatusInternalServerError, "internal", "an event could not be rendered as OCSF")
			return
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-export-ocsf.jsonl"`)
	for _, raw := range out {
		w.Write(append(raw, '\n'))
	}
}

func (s *Server) authorizeExport(w http.ResponseWriter, r *http.Request, q accessQuery, withProofs bool, format string) (grant, narrowed, bool) {
	g0, err := peekGrant(s, r)
	var extra []audit.Draft
	if err == nil {
		d, derr := audit.AuditExport(audit.AuditExportParams{
			Core:  audit.Core{Principal: principalOf(g0), Outcome: "allowed", Resource: "events", Authority: g0.ID},
			Scope: g0.Scope.Map(), Format: format, WithProofs: withProofs,
		})
		if derr == nil {
			extra = append(extra, d)
		}
	}
	return s.authorize(w, r, q, extra...)
}
