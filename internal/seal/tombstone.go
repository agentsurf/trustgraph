package seal

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// Tombstone is a verified tombstone.
type Tombstone struct {
	Segment, TreeRoot, Rule, DeletedAt, DeletedBy string
	Lines                                         int64
}

// CheckTombstone looks for the tombstone of a segment and verifies it. It
// returns nil, nil if there is none.
func CheckTombstone(ctx context.Context, store objstore.Store, tenant, segmentKey string, pub ed25519.PublicKey) (*Tombstone, error) {
	data, err := store.Get(ctx, segment.TombstoneKey(tenant, segmentKey))
	if errors.Is(err, objstore.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v, err := contract.ParseJSON(data)
	doc, _ := v.(map[string]any)
	body, _ := doc["tombstone"].(map[string]any)
	sig, _ := doc["signature"].(map[string]any)
	if err != nil || body == nil || sig == nil {
		return nil, errors.New("the tombstone is not a signed tombstone")
	}
	raw, err := contract.Canonicalize(body)
	if err != nil {
		return nil, err
	}
	value, _ := sig["value"].(string)
	sigBytes, err := hex.DecodeString(value)
	if err != nil || !ed25519.Verify(pub, raw, sigBytes) {
		return nil, errors.New("the tombstone's signature is not the tenant's")
	}
	str := func(k string) string { s, _ := body[k].(string); return s }
	lines, _ := body["lines"].(float64)
	t := &Tombstone{Segment: str("segment"), TreeRoot: str("tree_root"), Rule: str("rule"), DeletedAt: str("deleted_at"), DeletedBy: str("deleted_by"), Lines: int64(lines)}
	if t.Segment != segmentKey || str("tenant") != tenant {
		return nil, errors.New("the tombstone names a different segment")
	}
	return t, nil
}
