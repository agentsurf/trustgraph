package seal

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// CheckpointVersion is the format version written into every checkpoint.
const CheckpointVersion = 1

// SegmentEntry records one sealed segment in a checkpoint. Together the
// entries are the manifest: enough to rebuild every view from the evidence
// log alone.
type SegmentEntry struct {
	Key            string
	Lines          int64
	TreeRoot       segment.Hash
	FirstIngestSeq int64
	LastIngestSeq  int64
	// Duplicates lists the 1-based lines whose event id was already sealed.
	// The lines stay in the immutable segment; views skip them.
	Duplicates []int64
}

// Checkpoint is the signed head of a tenant's chain after some segments.
type Checkpoint struct {
	Tenant            string
	Seq               int64
	PreviousChainRoot segment.Hash
	Segments          []SegmentEntry
	ChainRoot         segment.Hash
	SignedAt          string
	KeyID             string
	Signature         []byte
}

// ComputeChainRoot folds the checkpoint's segments onto the previous root.
func (c *Checkpoint) ComputeChainRoot() segment.Hash {
	root := c.PreviousChainRoot
	for _, s := range c.Segments {
		root = segment.ChainRoot(root, s.TreeRoot, s.Key)
	}
	return root
}

func (c *Checkpoint) body() map[string]any {
	segs := make([]any, len(c.Segments))
	for i, s := range c.Segments {
		dups := make([]any, len(s.Duplicates))
		for j, d := range s.Duplicates {
			dups[j] = d
		}
		segs[i] = map[string]any{
			"key":              s.Key,
			"lines":            s.Lines,
			"tree_root":        s.TreeRoot.String(),
			"first_ingest_seq": s.FirstIngestSeq,
			"last_ingest_seq":  s.LastIngestSeq,
			"duplicates":       dups,
		}
	}
	return map[string]any{
		"version":             CheckpointVersion,
		"tenant":              c.Tenant,
		"seq":                 c.Seq,
		"previous_chain_root": c.PreviousChainRoot.String(),
		"segments":            segs,
		"chain_root":          c.ChainRoot.String(),
		"signed_at":           c.SignedAt,
		"key_id":              c.KeyID,
	}
}

// SigningBytes is what the signature covers: the canonical JSON of the
// checkpoint body.
func (c *Checkpoint) SigningBytes() ([]byte, error) { return contract.Canonicalize(c.body()) }

// Marshal writes the checkpoint file: the body and its signature, in
// canonical JSON, so the same checkpoint is always the same bytes.
func (c *Checkpoint) Marshal() ([]byte, error) {
	if len(c.Signature) == 0 {
		return nil, errors.New("checkpoint is not signed")
	}
	return contract.Canonicalize(map[string]any{
		"checkpoint": c.body(),
		"signature":  hex.EncodeToString(c.Signature),
	})
}

// Verify checks the signature against a public key.
func (c *Checkpoint) Verify(pub ed25519.PublicKey) error {
	if KeyID(pub) != c.KeyID {
		return fmt.Errorf("signed by key %s, not by %s", c.KeyID, KeyID(pub))
	}
	msg, err := c.SigningBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, c.Signature) {
		return errors.New("signature does not match")
	}
	return nil
}

// ParseCheckpoint reads a checkpoint file. It checks the shape, not the
// signature or the chain.
func ParseCheckpoint(data []byte) (*Checkpoint, error) {
	v, err := contract.ParseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("checkpoint is not valid JSON: %w", err)
	}
	top, _ := v.(map[string]any)
	body, _ := top["checkpoint"].(map[string]any)
	sigHex, _ := top["signature"].(string)
	if body == nil || sigHex == "" || len(top) != 2 {
		return nil, errors.New("checkpoint must hold exactly a checkpoint and a signature")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return nil, errors.New("signature is not hex")
	}
	c := &Checkpoint{Signature: sig}
	r := reader{m: body}
	if ver := r.integer("version"); r.err == nil && ver != CheckpointVersion {
		return nil, fmt.Errorf("checkpoint version %d is not supported", ver)
	}
	c.Tenant = r.str("tenant")
	c.Seq = r.integer("seq")
	c.PreviousChainRoot = r.hash("previous_chain_root")
	c.ChainRoot = r.hash("chain_root")
	c.SignedAt = r.str("signed_at")
	c.KeyID = r.str("key_id")
	segs, ok := body["segments"].([]any)
	if !ok {
		return nil, errors.New("checkpoint has no segments list")
	}
	for i, raw := range segs {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("segment entry %d is not an object", i)
		}
		sr := reader{m: m}
		e := SegmentEntry{
			Key:            sr.str("key"),
			Lines:          sr.integer("lines"),
			TreeRoot:       sr.hash("tree_root"),
			FirstIngestSeq: sr.integer("first_ingest_seq"),
			LastIngestSeq:  sr.integer("last_ingest_seq"),
		}
		dups, ok := m["duplicates"].([]any)
		if !ok {
			return nil, fmt.Errorf("segment entry %d has no duplicates list", i)
		}
		for _, d := range dups {
			n, ok := d.(float64)
			if !ok || n < 1 || n > float64(e.Lines) || n != float64(int64(n)) {
				return nil, fmt.Errorf("segment entry %d has a bad duplicate line", i)
			}
			e.Duplicates = append(e.Duplicates, int64(n))
		}
		if sr.err != nil {
			return nil, fmt.Errorf("segment entry %d: %w", i, sr.err)
		}
		c.Segments = append(c.Segments, e)
	}
	if r.err != nil {
		return nil, r.err
	}
	return c, nil
}

type reader struct {
	m   map[string]any
	err error
}

func (r *reader) str(k string) string {
	s, ok := r.m[k].(string)
	if (!ok || s == "") && r.err == nil {
		r.err = fmt.Errorf("checkpoint field %s is missing", k)
	}
	return s
}

func (r *reader) integer(k string) int64 {
	f, ok := r.m[k].(float64)
	if (!ok || f != float64(int64(f)) || f < 0) && r.err == nil {
		r.err = fmt.Errorf("checkpoint field %s is not a whole number", k)
	}
	return int64(f)
}

func (r *reader) hash(k string) segment.Hash {
	h, err := segment.ParseHash(r.str(k))
	if err != nil && r.err == nil {
		r.err = fmt.Errorf("checkpoint field %s: %w", k, err)
	}
	return h
}
