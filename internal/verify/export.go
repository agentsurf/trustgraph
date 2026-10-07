package verify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// ExportOptions say how to trust the checkpoints an export carries.
type ExportOptions struct {
	// PublicKey verifies checkpoint signatures. When nil, Anchor must be set
	// and the key published there is used.
	PublicKey ed25519.PublicKey
	// Anchor, when set, is storage the customer owns. Each checkpoint in the
	// export must then be identical to the anchor's copy.
	Anchor objstore.Store
}

// ExportReport is the outcome of checking an export.
type ExportReport struct {
	Tenant      string
	Events      int
	Checkpoints int
	Problems    []string
}

// OK reports whether every event in the export was proved.
func (r *ExportReport) OK() bool { return len(r.Problems) == 0 }

// Export checks an export file: each event's line hashes, by its inclusion
// proof, to the root of a segment named in a checkpoint that the tenant's key
// signed. It needs the file and the public key, and nothing from the service.
func Export(ctx context.Context, in io.Reader, o ExportOptions) (*ExportReport, error) {
	if o.PublicKey == nil && o.Anchor == nil {
		return nil, errors.New("checking an export needs the tenant's public key, or the anchor to read it from")
	}
	r := &ExportReport{}
	bad := func(format string, a ...any) { r.Problems = append(r.Problems, fmt.Sprintf(format, a...)) }
	checkpoints := map[int64]*seal.Checkpoint{}
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 0, 1<<20), 64<<20)
	lineNo, declared, ended := 0, -1, false
	for scan.Scan() {
		lineNo++
		if len(bytes.TrimSpace(scan.Bytes())) == 0 {
			continue
		}
		v, err := contract.ParseJSON(scan.Bytes())
		m, _ := v.(map[string]any)
		if err != nil || m == nil {
			bad("line %d is not a JSON object", lineNo)
			continue
		}
		if ended {
			bad("line %d comes after the end of the export", lineNo)
			continue
		}
		switch {
		case m["export"] != nil:
			head, _ := m["export"].(map[string]any)
			if ver, _ := head["version"].(float64); ver != 1 {
				return nil, fmt.Errorf("export version %v is not supported", head["version"])
			}
			r.Tenant, _ = head["tenant"].(string)
			if proofs, _ := head["proofs"].(bool); !proofs {
				return nil, errors.New("this export was made without proofs, so there is nothing to verify")
			}
		case m["checkpoint"] != nil:
			raw, _ := m["checkpoint"].(string)
			cp, err := seal.ParseCheckpoint([]byte(raw))
			if err != nil {
				bad("line %d: %v", lineNo, err)
				continue
			}
			if cp.Tenant != r.Tenant {
				bad("line %d: checkpoint %d belongs to tenant %s", lineNo, cp.Seq, cp.Tenant)
				continue
			}
			pub := o.PublicKey
			if pub == nil {
				keyRaw, err := o.Anchor.Get(ctx, segment.PublicKeyKey(cp.Tenant, cp.KeyID))
				if err != nil {
					bad("checkpoint %d: public key %s is not in the anchor", cp.Seq, cp.KeyID)
					continue
				}
				if pub, err = seal.DecodePublicKey(keyRaw); err != nil {
					bad("checkpoint %d: published public key: %v", cp.Seq, err)
					continue
				}
			}
			if err := cp.Verify(pub); err != nil {
				bad("checkpoint %d: %v", cp.Seq, err)
				continue
			}
			if cp.ComputeChainRoot() != cp.ChainRoot {
				bad("checkpoint %d: chain root does not match its own segment list", cp.Seq)
				continue
			}
			if o.Anchor != nil {
				have, err := o.Anchor.Get(ctx, segment.CheckpointKey(cp.Tenant, cp.Seq))
				if err != nil || !bytes.Equal(have, []byte(raw)) {
					bad("checkpoint %d is not the one in the anchor", cp.Seq)
					continue
				}
			}
			checkpoints[cp.Seq] = cp
			r.Checkpoints++
		case m["line"] != nil:
			r.Events++
			if err := checkExportEvent(m, r.Tenant, checkpoints); err != nil {
				bad("event %d (line %d): %v", r.Events, lineNo, err)
			}
		case m["end"] != nil:
			end, _ := m["end"].(map[string]any)
			n, _ := end["events"].(float64)
			declared, ended = int(n), true
		default:
			bad("line %d is not part of an export", lineNo)
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	switch {
	case r.Tenant == "":
		return nil, errors.New("this is not an export: it has no header")
	case !ended:
		bad("the export is cut short: it has no end line")
	case declared != r.Events:
		bad("the export says it holds %d events and holds %d", declared, r.Events)
	}
	return r, nil
}

func checkExportEvent(m map[string]any, tenant string, checkpoints map[int64]*seal.Checkpoint) error {
	line, _ := m["line"].(string)
	proof, _ := m["proof"].(map[string]any)
	if line == "" || proof == nil {
		return errors.New("it has no proof")
	}
	num := func(k string) int64 { f, _ := proof[k].(float64); return int64(f) }
	segKey, _ := proof["segment"].(string)
	cp := checkpoints[num("checkpoint_seq")]
	if cp == nil {
		return fmt.Errorf("its checkpoint %d is not in the export, or did not verify", num("checkpoint_seq"))
	}
	var entry *seal.SegmentEntry
	for i := range cp.Segments {
		if cp.Segments[i].Key == segKey {
			entry = &cp.Segments[i]
		}
	}
	if entry == nil {
		return fmt.Errorf("checkpoint %d does not seal segment %s", cp.Seq, segKey)
	}
	if entry.Lines != num("tree_size") {
		return errors.New("the proof's tree size is not the segment's")
	}
	rawPath, _ := proof["path"].([]any)
	path := make([]segment.Hash, 0, len(rawPath))
	for _, p := range rawPath {
		s, _ := p.(string)
		h, err := segment.ParseHash(s)
		if err != nil {
			return errors.New("the proof's path is damaged")
		}
		path = append(path, h)
	}
	root, err := segment.RootFromProof(segment.LeafHash([]byte(line)), int(num("line")-1), int(entry.Lines), path)
	if err != nil {
		return err
	}
	if root != entry.TreeRoot {
		return fmt.Errorf("it does not match checkpoint %d: the event was altered, or was never sealed there", cp.Seq)
	}
	v, err := contract.ParseJSON([]byte(line))
	ev, _ := v.(map[string]any)
	if err != nil || ev == nil || ev[contract.FieldTenant] != tenant {
		return errors.New("it is not an event of this tenant")
	}
	return nil
}
