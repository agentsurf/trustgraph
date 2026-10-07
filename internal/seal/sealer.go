package seal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// Sealer seals accepted segments. One sealer per tenant runs at a time; the
// database transaction enforces that.
type Sealer struct {
	Evidence objstore.Store
	Anchor   objstore.Store // storage the customer owns
	DB       *db.DB
	Signer   Signer
	Log      *slog.Logger

	// Settle is how old a segment must be before it is sealed, so that a
	// write still in flight is not skipped past.
	Settle time.Duration
	// Lookback is how far back each pass lists for unsealed segments. A full
	// scan, which finds anything older, runs on the first pass and then every
	// FullScanEvery passes.
	Lookback      time.Duration
	FullScanEvery int
	// Grace is how long a sequence hole may stay unexplained before it is a
	// loss finding. SilentAfter is how long after its last heartbeat a
	// running emitter is taken to be dead.
	Grace time.Duration
	// Sampled names the classes thinned at the collector by a published rule.
	Sampled     map[string]bool
	SilentAfter time.Duration
	Now         func() time.Time

	passes map[string]int
	// failing remembers what is already known to be failing, so a long
	// outage is logged once and not on every pass.
	failing map[string]bool
}

// report logs a failure the first time it is seen and its recovery once.
func (s *Sealer) report(what string, err error, attrs ...any) {
	if s.failing == nil {
		s.failing = map[string]bool{}
	}
	switch {
	case err != nil && !s.failing[what]:
		s.failing[what] = true
		s.Log.Error(what, append(attrs, "error", err)...)
	case err == nil && s.failing[what]:
		delete(s.failing, what)
		s.Log.Info("recovered: "+what, attrs...)
	}
}

func (s *Sealer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Run seals every tenant on each tick until the context ends.
func (s *Sealer) Run(ctx context.Context, interval time.Duration) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		s.Pass(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Pass runs one sealing pass over every tenant. A failure for one tenant is
// logged and does not stop the others.
func (s *Sealer) Pass(ctx context.Context) {
	tenants, err := control.Tenants(ctx, s.DB)
	if ctx.Err() != nil {
		return
	}
	s.report("sealer cannot reach the database; sealing is paused", err)
	if err != nil {
		return
	}
	for _, t := range tenants {
		if ctx.Err() != nil {
			return
		}
		cp, err := s.SealTenant(ctx, t.ID)
		if ctx.Err() != nil {
			return
		}
		s.report("sealing failed for tenant "+t.ID, err)
		if err != nil {
			continue
		}
		if cp != nil {
			s.Log.Info("sealed", "tenant", t.ID, "checkpoint", cp.Seq, "segments", len(cp.Segments), "chain_root", cp.ChainRoot.String())
		}
	}
}

// head is the state of a tenant's chain in the database.
type head struct {
	seq           int64
	chainRoot     segment.Hash
	lastIngestSeq int64
}

func readHead(ctx context.Context, tx *db.Tx, tenant string) (head, error) {
	var h head
	var root string
	err := tx.QueryRow(ctx, `select seq, chain_root from checkpoints where tenant_id = ? order by seq desc limit 1`, tenant).Scan(&h.seq, &root)
	if errors.Is(err, sql.ErrNoRows) {
		return h, nil // genesis: sequence 0 and an all-zero root
	}
	if err != nil {
		return h, err
	}
	if h.chainRoot, err = segment.ParseHash(root); err != nil {
		return h, fmt.Errorf("stored chain root: %w", err)
	}
	var last sql.NullInt64
	if err := tx.QueryRow(ctx, `select max(last_ingest_seq) from segments where tenant_id = ?`, tenant).Scan(&last); err != nil {
		return h, err
	}
	h.lastIngestSeq = last.Int64
	return h, nil
}

// SealTenant seals every settled, unsealed segment of one tenant into one new
// checkpoint. It returns nil when there was nothing to seal.
func (s *Sealer) SealTenant(ctx context.Context, tenant string) (*Checkpoint, error) {
	if s.passes == nil {
		s.passes = map[string]int{}
	}
	pass := s.passes[tenant]
	s.passes[tenant]++
	full := pass == 0 || (s.FullScanEvery > 0 && pass%s.FullScanEvery == 0)

	var sealed *Checkpoint
	err := s.DB.TenantTx(ctx, tenant, func(tx *db.Tx) (txErr error) {
		// A checkpoint written just before a crash is in the evidence log
		// but not in the database. Take it in before sealing anything new.
		if err := s.recover(ctx, tx, tenant); err != nil {
			return fmt.Errorf("recovering checkpoints: %w", err)
		}
		if err := s.anchorPending(ctx, tx, tenant); err != nil {
			return fmt.Errorf("anchoring: %w", err)
		}
		h, err := readHead(ctx, tx, tenant)
		if err != nil {
			return err
		}
		keys, err := s.unsealed(ctx, tx, tenant, full)
		if err != nil {
			return err
		}
		// Completeness is brought up to date on every pass, sealed anything
		// or not: a hole ages into a finding, and a silent emitter is noticed,
		// by time passing.
		defer func() {
			if txErr == nil {
				txErr = s.account(ctx, tx, tenant)
			}
		}()
		if len(keys) == 0 {
			return nil
		}

		cp := &Checkpoint{Tenant: tenant, Seq: h.seq + 1, PreviousChainRoot: h.chainRoot}
		next := h.lastIngestSeq
		for _, key := range keys {
			entry, err := s.sealSegment(ctx, tx, tenant, key, next+1, nil)
			if errors.Is(err, errUnreadable) {
				// Left unsealed and reported by the verifier. It must not
				// stall the chain.
				s.Log.Error("segment cannot be sealed; left unsealed", "tenant", tenant, "segment", key, "error", err)
				continue
			}
			if err != nil {
				return err
			}
			next = entry.LastIngestSeq
			cp.Segments = append(cp.Segments, *entry)
		}
		if len(cp.Segments) == 0 {
			return nil
		}
		cp.ChainRoot = cp.ComputeChainRoot()
		cp.SignedAt = contract.FormatTime(s.now())
		pub, err := s.Signer.PublicKey(ctx, tenant)
		if err != nil {
			return err
		}
		cp.KeyID = KeyID(pub)
		msg, err := cp.SigningBytes()
		if err != nil {
			return err
		}
		sig, keyID, err := s.Signer.Sign(ctx, tenant, msg)
		if err != nil {
			return err
		}
		if keyID != cp.KeyID {
			return errors.New("signing key changed while sealing")
		}
		cp.Signature = sig
		file, err := cp.Marshal()
		if err != nil {
			return err
		}
		// The evidence log first: it is the source of truth. If the process
		// dies after this write, recover takes the checkpoint in next time.
		if err := putSame(ctx, s.Evidence, segment.CheckpointKey(tenant, cp.Seq), file); err != nil {
			return fmt.Errorf("writing checkpoint: %w", err)
		}
		if err := insertCheckpoint(ctx, tx, cp); err != nil {
			return err
		}
		sealed = cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	if sealed != nil {
		// Copy to storage the customer owns. A failure here is retried on
		// the next pass; the checkpoint is already sealed.
		if err := s.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error { return s.anchorPending(ctx, tx, tenant) }); err != nil {
			s.Log.Error("checkpoint not yet copied to the anchor; will retry", "tenant", tenant, "checkpoint", sealed.Seq, "error", err)
		}
	}
	return sealed, nil
}

// account brings the tenant's completeness state up to date and logs what it
// raised.
func (s *Sealer) account(ctx context.Context, tx *db.Tx, tenant string) error {
	res, err := completeness.Evaluate(ctx, tx, tenant, completeness.Options{Grace: s.Grace, SilentAfter: s.SilentAfter, Now: s.now(), Sampled: s.Sampled})
	if err != nil {
		return fmt.Errorf("completeness: %w", err)
	}
	for _, f := range res.Raised {
		s.Log.Warn("finding raised", "tenant", tenant, "kind", f.Kind, "subject", f.Subject, "id", f.ID)
	}
	return nil
}

// putSame writes an object, and accepts that it is already there only if the
// bytes are identical.
func putSame(ctx context.Context, store objstore.Store, key string, data []byte) error {
	err := store.Put(ctx, key, data)
	if !errors.Is(err, objstore.ErrExists) {
		return err
	}
	have, err := store.Get(ctx, key)
	if err != nil {
		return err
	}
	if !bytes.Equal(have, data) {
		return fmt.Errorf("%s already exists in %s with different content", key, store.Describe())
	}
	return nil
}

// unsealed lists settled segments that no checkpoint covers, oldest first.
func (s *Sealer) unsealed(ctx context.Context, tx *db.Tx, tenant string, full bool) ([]string, error) {
	now := s.now()
	var keys []string
	if full {
		all, err := s.Evidence.List(ctx, segment.Prefix(tenant))
		if err != nil {
			return nil, err
		}
		keys = all
	} else {
		from := now.Add(-s.Lookback).UTC().Truncate(time.Hour)
		for _, rc := range contract.RetentionClasses {
			for h := from; !h.After(now); h = h.Add(time.Hour) {
				part, err := s.Evidence.List(ctx, segment.HourPrefix(tenant, rc, h))
				if err != nil {
					return nil, err
				}
				keys = append(keys, part...)
			}
		}
	}
	type candidate struct {
		key, id string
	}
	var out []candidate
	for _, key := range keys {
		parts, err := segment.ParseKey(key)
		if err != nil || parts.Tenant != tenant {
			s.Log.Warn("object under the segment prefix is not a segment; ignored", "key", key)
			continue
		}
		if now.Sub(parts.Time) < s.Settle {
			continue
		}
		var n int
		if err := tx.QueryRow(ctx, `select count(*) from segments where tenant_id = ? and segment_key = ?`, tenant, key).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			out = append(out, candidate{key, parts.ID})
		}
	}
	// The segment id is a UUIDv7, so this is the order segments were written.
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	sorted := make([]string, len(out))
	for i, c := range out {
		sorted[i] = c.key
	}
	return sorted, nil
}

// errUnreadable marks a segment whose content cannot be sealed. Any other
// error from sealSegment is a database failure and must abort the pass.
var errUnreadable = errors.New("segment is unreadable")

// sealSegment reads one segment, hashes it and records each event id. With
// known nil it finds duplicates by id; when replaying a checkpoint it takes
// them from the checkpoint instead.
func (s *Sealer) sealSegment(ctx context.Context, tx *db.Tx, tenant, key string, firstSeq int64, known *SegmentEntry) (*SegmentEntry, error) {
	// Read and check everything before the first database write, so an
	// unreadable segment leaves no rows behind.
	data, err := s.Evidence.Get(ctx, key)
	if err != nil {
		if errors.Is(err, objstore.ErrNotFound) {
			return nil, fmt.Errorf("%w: %v", errUnreadable, err)
		}
		return nil, err
	}
	lines, err := segment.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreadable, err)
	}
	root, err := segment.RootOfLines(lines)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreadable, err)
	}
	ids := make([]string, len(lines))
	events := make([]map[string]any, len(lines))
	for i, line := range lines {
		v, err := contract.ParseJSON(line)
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %v", errUnreadable, i+1, err)
		}
		ev, _ := v.(map[string]any)
		id, _ := ev[contract.FieldID].(string)
		if id == "" {
			return nil, fmt.Errorf("%w: line %d has no event id", errUnreadable, i+1)
		}
		if t, _ := ev[contract.FieldTenant].(string); t != tenant {
			return nil, fmt.Errorf("%w: line %d belongs to tenant %q", errUnreadable, i+1, t)
		}
		ids[i] = id
		events[i] = ev
	}
	entry := &SegmentEntry{
		Key: key, Lines: int64(len(lines)), TreeRoot: root,
		FirstIngestSeq: firstSeq, LastIngestSeq: firstSeq + int64(len(lines)) - 1,
	}
	isDup := map[int64]bool{}
	if known != nil {
		if known.TreeRoot != root || known.Lines != entry.Lines {
			return nil, fmt.Errorf("%w: it no longer matches its checkpoint", errUnreadable)
		}
		entry = known
		for _, d := range known.Duplicates {
			isDup[d] = true
		}
	}

	const insertFirst = `insert into sealed_events (tenant_id, id, segment_key, line) values (?, ?, ?, ?) on conflict (tenant_id, id) do nothing`
	for i, id := range ids {
		n := int64(i + 1)
		if !isDup[n] {
			res, err := tx.Exec(ctx, insertFirst, tenant, id, key, n)
			if err != nil {
				return nil, err
			}
			if added, _ := res.RowsAffected(); added == 0 && known == nil {
				isDup[n] = true
				entry.Duplicates = append(entry.Duplicates, n)
			}
		}
		if !isDup[n] {
			// Each event counts once towards its emitter's sequence.
			if err := completeness.Track(ctx, tx, tenant, events[i]); err != nil {
				return nil, err
			}
		}
		if isDup[n] {
			if _, err := tx.Exec(ctx, `insert into duplicates (tenant_id, segment_key, line, id) values (?, ?, ?, ?) on conflict (tenant_id, segment_key, line) do nothing`, tenant, key, n, id); err != nil {
				return nil, err
			}
		}
	}
	return entry, nil
}

func insertCheckpoint(ctx context.Context, tx *db.Tx, cp *Checkpoint) error {
	root := cp.PreviousChainRoot
	for _, e := range cp.Segments {
		parts, err := segment.ParseKey(e.Key)
		if err != nil {
			return err
		}
		root = segment.ChainRoot(root, e.TreeRoot, e.Key)
		if _, err := tx.Exec(ctx, `insert into segments (tenant_id, segment_key, retention_class, line_count, first_ingest_seq, last_ingest_seq, tree_root, chain_root, checkpoint_seq, sealed_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cp.Tenant, e.Key, parts.RetentionClass, e.Lines, e.FirstIngestSeq, e.LastIngestSeq, e.TreeRoot.String(), root.String(), cp.Seq, cp.SignedAt); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `insert into checkpoints (tenant_id, seq, chain_root, signature, key_id, signed_at) values (?, ?, ?, ?, ?, ?)`,
		cp.Tenant, cp.Seq, cp.ChainRoot.String(), fmt.Sprintf("%x", cp.Signature), cp.KeyID, cp.SignedAt)
	return err
}

// recover takes in checkpoints that are in the evidence log but not in the
// database. This is also how the sealer's tables are rebuilt from nothing.
func (s *Sealer) recover(ctx context.Context, tx *db.Tx, tenant string) error {
	pub, err := s.Signer.PublicKey(ctx, tenant)
	if err != nil {
		return err
	}
	for {
		h, err := readHead(ctx, tx, tenant)
		if err != nil {
			return err
		}
		data, err := s.Evidence.Get(ctx, segment.CheckpointKey(tenant, h.seq+1))
		if errors.Is(err, objstore.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		cp, err := ParseCheckpoint(data)
		if err != nil {
			return fmt.Errorf("checkpoint %d: %w", h.seq+1, err)
		}
		switch {
		case cp.Tenant != tenant || cp.Seq != h.seq+1:
			return fmt.Errorf("checkpoint %d is for tenant %s sequence %d", h.seq+1, cp.Tenant, cp.Seq)
		case cp.PreviousChainRoot != h.chainRoot:
			return fmt.Errorf("checkpoint %d does not follow the chain in the database", cp.Seq)
		case cp.ComputeChainRoot() != cp.ChainRoot:
			return fmt.Errorf("checkpoint %d has a chain root that does not match its segments", cp.Seq)
		}
		if err := cp.Verify(pub); err != nil {
			return fmt.Errorf("checkpoint %d: %w", cp.Seq, err)
		}
		for i := range cp.Segments {
			e := &cp.Segments[i]
			if _, err := s.sealSegment(ctx, tx, tenant, e.Key, e.FirstIngestSeq, e); err != nil {
				return fmt.Errorf("checkpoint %d: %w", cp.Seq, err)
			}
		}
		if err := insertCheckpoint(ctx, tx, cp); err != nil {
			return err
		}
		s.Log.Info("took in a checkpoint found in the evidence log", "tenant", tenant, "checkpoint", cp.Seq)
	}
}

// anchorPending copies every checkpoint not yet in the customer's storage.
func (s *Sealer) anchorPending(ctx context.Context, tx *db.Tx, tenant string) error {
	rows, err := tx.Query(ctx, `select seq from checkpoints where tenant_id = ? and anchored_at is null order by seq`, tenant)
	if err != nil {
		return err
	}
	var pending []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, seq)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, seq := range pending {
		key := segment.CheckpointKey(tenant, seq)
		data, err := s.Evidence.Get(ctx, key)
		if err != nil {
			return err
		}
		if err := putSame(ctx, s.Anchor, key, data); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update checkpoints set anchored_at = ? where tenant_id = ? and seq = ?`, contract.FormatTime(s.now()), tenant, seq); err != nil {
			return err
		}
	}
	return nil
}
