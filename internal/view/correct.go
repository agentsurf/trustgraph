package view

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// KindCorrection is the finding raised when an edge that something may have
// been reported on is replaced by one that says something different.
const KindCorrection = "correction"

// maxCited bounds how many earlier reads one correction lists.
const maxCited = 50

// correct raises a correction when a superseding edge names a different
// parent from the edge it replaces, and something was reported on the old
// one: a read was answered with it, or a finding was raised about it. Being wrong is handled in the open: the
// old edge is kept, and whoever was shown it is told. The correction cites
// the reads that were answered with the old edge, and any earlier finding
// about the same event.
func correct(ctx context.Context, tx *db.Tx, tenant, newID string, e pack.Edge) error {
	var oldFrom, oldTo, oldMethod string
	var oldConfidence float64
	err := tx.QueryRow(ctx, `select from_event, to_event, method, confidence from edges where tenant_id = ? and id = ?`, tenant, e.Supersedes).
		Scan(&oldFrom, &oldTo, &oldMethod, &oldConfidence)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && oldFrom == e.From && oldTo == e.To) {
		return nil // the same link on better grounds changes no answer
	}
	if err != nil {
		return err
	}
	// One correction per replacement, however often the views are rebuilt.
	all, err := completeness.Findings(ctx, tx, tenant, false)
	if err != nil {
		return err
	}
	var builtOn []any
	for _, f := range all {
		if f.Kind == KindCorrection && f.Body["superseded_edge"] == e.Supersedes {
			return nil
		}
		// Only what had been raised by then was built on the old edge. In a
		// rebuild, findings raised after it are already there.
		if (f.Subject == oldTo || f.Subject == oldFrom) && f.AsOf < e.AssertedAt {
			builtOn = append(builtOn, f.ID)
		}
	}
	// The reads that asked about either end of the old edge before it was replaced.
	rows, err := tx.Query(ctx, `select id, body from events_idx where tenant_id = ? and class = 'audit.query' and receipt_time <= ? order by ingest_seq`, tenant, e.AssertedAt)
	if err != nil {
		return err
	}
	var reads []any
	for rows.Next() {
		var id, body string
		if err := rows.Scan(&id, &body); err != nil {
			rows.Close()
			return err
		}
		if (strings.Contains(body, oldTo) || strings.Contains(body, oldFrom)) && len(reads) < maxCited {
			reads = append(reads, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if reads == nil && builtOn == nil {
		// Nothing was reported on the old edge, so there is nobody to
		// correct. The edge is still superseded, and both are kept.
		return nil
	}
	body := map[string]any{
		"event": oldTo, "superseded_edge": e.Supersedes, "by_edge": newID, "reason": e.Reason,
		"was": map[string]any{"from": oldFrom, "method": oldMethod, "confidence": oldConfidence},
		"is":  map[string]any{"from": e.From, "method": e.Method, "confidence": e.Confidence},
	}
	if reads != nil {
		body["reads_answered_with_the_old_edge"] = reads
	}
	if builtOn != nil {
		body["earlier_findings"] = builtOn
	}
	// Round-trip so the stored body has plain JSON types.
	raw, _ := json.Marshal(body)
	json.Unmarshal(raw, &body)
	// One correction per replaced edge: its id is derived from the edge, so
	// a rebuild, or a rebuild racing the worker, cannot raise it twice.
	sum := sha256.Sum256([]byte(tenant + "\x00" + e.Supersedes))
	_, err = completeness.Raise(ctx, tx, tenant, &completeness.Finding{
		ID: "cor_" + hex.EncodeToString(sum[:16]), Kind: KindCorrection, Subject: oldTo, AsOf: e.AssertedAt, Body: body,
	})
	return err
}
