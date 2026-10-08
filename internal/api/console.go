package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/view"
)

// Authorize checks the request's grant for a read of the whole tenant and
// records the read, exactly as the API's own endpoints do. The console uses
// it so that a page view is an audited read like any other. With operator
// set, only an operator grant passes. On refusal it has already answered.
func (s *Server) Authorize(w http.ResponseWriter, r *http.Request, operator bool) (access.Grant, bool) {
	g, _, ok := s.authorizeWith(w, r, access.Query{}, readOptions{wholeTenant: true, operator: operator})
	return g, ok
}

// ExportEvents returns an export, with inclusion proofs, of the named
// events. It is the same document /v1/export produces, so verify.Export
// checks it: each event's line against its segment's hash tree, and the
// tree against a signed checkpoint.
func (s *Server) ExportEvents(ctx context.Context, tenant string, ids []string) ([]byte, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var found []row
	var watermark int64
	err := s.DB.TenantTx(ctx, tenant, func(tx *db.Tx) (err error) {
		if watermark, err = view.Watermark(ctx, tx, tenant); err != nil {
			return err
		}
		marks := strings.TrimSuffix(strings.Repeat("?, ", len(ids)), ", ")
		args := []any{tenant}
		for _, id := range ids {
			args = append(args, id)
		}
		found, err = scanRows(ctx, tx, `select `+rowColumns+` from events_idx e where e.tenant_id = ? and e.id in (`+marks+`) order by e.ingest_seq`, args...)
		return err
	})
	if err != nil {
		return nil, err
	}
	var out []byte
	line := func(m map[string]any) error {
		raw, err := contract.Canonicalize(m)
		out = append(append(out, raw...), '\n')
		return err
	}
	if err := line(map[string]any{"export": map[string]any{
		"version": ExportVersion, "tenant": tenant, "as_of": contract.FormatTime(s.now()),
		"watermark": map[string]any{"checkpoint_seq": watermark}, "scope": map[string]any{}, "query": "", "proofs": true,
	}}); err != nil {
		return nil, err
	}
	checkpoints := map[int64][]byte{}
	sent := map[int64]bool{}
	for _, r := range found {
		p, err := prove(ctx, s.Evidence, tenant, r, checkpoints)
		if err != nil {
			return nil, err
		}
		if !sent[r.checkpoint] {
			sent[r.checkpoint] = true
			if err := line(map[string]any{"checkpoint": string(p.checkpoint)}); err != nil {
				return nil, err
			}
		}
		if err := line(map[string]any{"line": r.body, "proof": p.proof}); err != nil {
			return nil, err
		}
	}
	return out, line(map[string]any{"end": map[string]any{"events": len(found)}})
}
