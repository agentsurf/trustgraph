// Package verify checks the evidence log against signed checkpoints. It needs
// only segments, checkpoints and a public key: no database and no trust in
// the service that wrote them.
package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// Options say what to verify and where to read it from.
type Options struct {
	Tenant string
	// Anchor is where checkpoints are read from: storage the customer owns.
	Anchor objstore.Store
	// Evidence is the evidence log. It may be nil when SegmentsDir is set.
	Evidence objstore.Store
	// SegmentsDir, when set, is a local copy of the segments to check in
	// place of the evidence log. A segment may be compressed or plain.
	SegmentsDir string
	// PublicKey verifies checkpoint signatures. When nil, the key published
	// in the anchor is used.
	PublicKey ed25519.PublicKey
	// EachLine, when set, is called with every line of every segment that
	// matches its checkpoint, in sealed order. A resent event's second copy
	// is skipped, as every view skips it.
	EachLine func(segmentKey string, line []byte)
}

// Report is the outcome. Verification passed when Problems is empty.
type Report struct {
	Tenant      string
	Checkpoints int
	Segments    int
	Events      int64
	Duplicates  int64
	ChainRoot   string
	// Tombstoned counts segments removed under a retention rule, each with
	// a signed tombstone in its place, and the events they held.
	Tombstoned       int
	TombstonedEvents int64
	// Unsealed lists segments that are accepted but not yet in a checkpoint.
	// That is normal for a short time and is not a problem.
	Unsealed []string
	Problems []string
}

// OK reports whether verification passed.
func (r *Report) OK() bool { return len(r.Problems) == 0 }

func (r *Report) problem(format string, a ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, a...))
}

// Run verifies one tenant. An error means verification could not be carried
// out; a failed verification is reported in Report.Problems.
func Run(ctx context.Context, o Options) (*Report, error) {
	if o.Tenant == "" || o.Anchor == nil {
		return nil, errors.New("verification needs a tenant and an anchor to read checkpoints from")
	}
	if o.Evidence == nil && o.SegmentsDir == "" {
		return nil, errors.New("verification needs the evidence log or a directory of segments")
	}
	r := &Report{Tenant: o.Tenant}
	keys, err := o.Anchor.List(ctx, segment.CheckpointPrefix(o.Tenant))
	if err != nil {
		return nil, fmt.Errorf("listing checkpoints in %s: %w", o.Anchor.Describe(), err)
	}
	if len(keys) == 0 {
		r.problem("no checkpoints for tenant %s in %s", o.Tenant, o.Anchor.Describe())
		return r, nil
	}

	var previous segment.Hash
	var lastIngestSeq int64
	sealed := map[string]bool{}
	pubs := map[string]ed25519.PublicKey{}
	for i, key := range keys {
		want := int64(i + 1)
		_, seq, err := segment.ParseCheckpointKey(key)
		if err != nil {
			r.problem("%s is not a checkpoint", key)
			return r, nil
		}
		if seq != want {
			r.problem("checkpoint %d is missing: found %d where %d should be", want, seq, want)
			return r, nil
		}
		data, err := o.Anchor.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		cp, err := seal.ParseCheckpoint(data)
		if err != nil {
			r.problem("checkpoint %d: %v", seq, err)
			return r, nil
		}
		if cp.Tenant != o.Tenant || cp.Seq != seq {
			r.problem("checkpoint %d names tenant %s sequence %d", seq, cp.Tenant, cp.Seq)
			return r, nil
		}
		pub := o.PublicKey
		if pub == nil {
			if pub = pubs[cp.KeyID]; pub == nil {
				raw, err := o.Anchor.Get(ctx, segment.PublicKeyKey(o.Tenant, cp.KeyID))
				if err != nil {
					r.problem("checkpoint %d: public key %s is not in the anchor; pass it with --public-key", seq, cp.KeyID)
					return r, nil
				}
				if pub, err = seal.DecodePublicKey(raw); err != nil {
					r.problem("checkpoint %d: published public key %s: %v", seq, cp.KeyID, err)
					return r, nil
				}
				pubs[cp.KeyID] = pub
			}
		}
		if err := cp.Verify(pub); err != nil {
			r.problem("checkpoint %d: %v", seq, err)
			return r, nil
		}
		if cp.PreviousChainRoot != previous {
			r.problem("checkpoint %d does not follow checkpoint %d: the chain is broken", seq, seq-1)
			return r, nil
		}
		if cp.ComputeChainRoot() != cp.ChainRoot {
			r.problem("checkpoint %d: chain root does not match its own segment list", seq)
			return r, nil
		}
		if o.Evidence != nil && o.SegmentsDir == "" {
			copyData, err := o.Evidence.Get(ctx, key)
			switch {
			case errors.Is(err, objstore.ErrNotFound):
				r.problem("checkpoint %d is in the anchor but missing from the evidence log", seq)
			case err != nil:
				return nil, err
			case !bytes.Equal(copyData, data):
				r.problem("checkpoint %d differs between the anchor and the evidence log", seq)
			}
		}
		for _, e := range cp.Segments {
			if sealed[e.Key] {
				r.problem("segment %s is sealed more than once", e.Key)
			}
			sealed[e.Key] = true
			if e.FirstIngestSeq != lastIngestSeq+1 || e.LastIngestSeq != e.FirstIngestSeq+e.Lines-1 {
				r.problem("segment %s: ingest sequence %d to %d does not follow %d", e.Key, e.FirstIngestSeq, e.LastIngestSeq, lastIngestSeq)
			}
			lastIngestSeq = e.LastIngestSeq
			r.Segments++
			r.Events += e.Lines
			r.Duplicates += int64(len(e.Duplicates))
			if err := checkSegment(ctx, o, e, seq, r, pub); err != nil {
				return nil, err
			}
		}
		previous = cp.ChainRoot
		r.Checkpoints++
	}
	r.ChainRoot = previous.String()

	if o.Evidence != nil && o.SegmentsDir == "" {
		all, err := o.Evidence.List(ctx, segment.Prefix(o.Tenant))
		if err != nil {
			return nil, err
		}
		for _, key := range all {
			if !sealed[key] {
				r.Unsealed = append(r.Unsealed, key)
			}
		}
	}
	return r, nil
}

// checkSegment recomputes one segment's tree root and compares it with the
// checkpoint that sealed it.
func checkSegment(ctx context.Context, o Options, e seal.SegmentEntry, seq int64, r *Report, pub ed25519.PublicKey) error {
	lines, err := readSegment(ctx, o, e.Key)
	if errors.Is(err, objstore.ErrNotFound) && o.Evidence != nil {
		// Removed under a retention rule? Then a signed tombstone stands in
		// its place and names exactly this segment. That is not a hole.
		t, terr := seal.CheckTombstone(ctx, o.Evidence, o.Tenant, e.Key, pub)
		switch {
		case terr != nil:
			r.problem("segment %s is missing and its tombstone does not hold: %v", e.Key, terr)
			return nil
		case t != nil && (t.TreeRoot != e.TreeRoot.String() || t.Lines != e.Lines):
			r.problem("segment %s is missing and its tombstone names different content than checkpoint %d sealed", e.Key, seq)
			return nil
		case t != nil:
			r.Tombstoned++
			r.TombstonedEvents += e.Lines
			return nil
		}
	}
	if errors.Is(err, objstore.ErrNotFound) {
		r.problem("segment %s is missing; checkpoint %d sealed it", e.Key, seq)
		return nil
	}
	var unreadable *unreadableError
	if errors.As(err, &unreadable) {
		r.problem("segment %s cannot be read: %v", e.Key, unreadable.err)
		return nil
	}
	if err != nil {
		return err
	}
	root, err := segment.RootOfLines(lines)
	if err != nil {
		r.problem("segment %s: %v", e.Key, err)
		return nil
	}
	if int64(len(lines)) != e.Lines || root != e.TreeRoot {
		r.problem("segment %s has been altered: its content does not match checkpoint %d", e.Key, seq)
		return nil
	}
	duplicate := map[int64]bool{}
	for _, d := range e.Duplicates {
		duplicate[d] = true
	}
	for i, line := range lines {
		if o.EachLine != nil && !duplicate[int64(i+1)] {
			o.EachLine(e.Key, line)
		}
		v, err := contract.ParseJSON(line)
		if err != nil {
			r.problem("segment %s line %d is not valid JSON: %v", e.Key, i+1, err)
			continue
		}
		canon, err := contract.Canonicalize(v)
		if err != nil || !bytes.Equal(canon, line) {
			r.problem("segment %s line %d is not in canonical form", e.Key, i+1)
		}
		if ev, _ := v.(map[string]any); ev == nil || ev[contract.FieldTenant] != o.Tenant {
			r.problem("segment %s line %d does not belong to tenant %s", e.Key, i+1, o.Tenant)
		}
	}
	return nil
}

type unreadableError struct{ err error }

func (u *unreadableError) Error() string { return u.err.Error() }

func readSegment(ctx context.Context, o Options, key string) ([][]byte, error) {
	if o.SegmentsDir == "" {
		data, err := o.Evidence.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		lines, err := segment.Decode(data)
		if err != nil {
			return nil, &unreadableError{err}
		}
		return lines, nil
	}
	// A local copy may keep the key's folders or be flat, and a segment may
	// have been decompressed so that it can be read.
	plain := strings.TrimSuffix(key, ".zst")
	for _, c := range []struct {
		path  string
		plain bool
	}{
		{filepath.Join(o.SegmentsDir, filepath.FromSlash(key)), false},
		{filepath.Join(o.SegmentsDir, path.Base(key)), false},
		{filepath.Join(o.SegmentsDir, filepath.FromSlash(plain)), true},
		{filepath.Join(o.SegmentsDir, path.Base(plain)), true},
	} {
		data, err := os.ReadFile(c.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var lines [][]byte
		if c.plain {
			lines, err = segment.SplitLines(data)
		} else {
			lines, err = segment.Decode(data)
		}
		if err != nil {
			return nil, &unreadableError{err}
		}
		return lines, nil
	}
	return nil, fmt.Errorf("%s: %w", key, objstore.ErrNotFound)
}
