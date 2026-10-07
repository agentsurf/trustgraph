package seal_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

var ctx = context.Background()

func count(t *testing.T, d *db.DB, tenant, table string) (n int) {
	t.Helper()
	err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from `+table+` where tenant_id = ?`, tenant).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSealing(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		srv := env.Ingest(t, clock)
		sealer := env.Sealer(clock)
		tenant := env.Tenant.ID

		// Six events: three control, three execution, so two segments.
		env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 1, 6))

		// Inside the settle window nothing is sealed.
		if cp, err := sealer.SealTenant(ctx, tenant); err != nil || cp != nil {
			t.Fatalf("sealed inside the settle window: %+v %v", cp, err)
		}
		if r := env.Verify(t); r.OK() || !strings.Contains(r.Problems[0], "no checkpoints") {
			t.Fatalf("verification before any checkpoint: %+v", r)
		}

		cp1 := env.Seal(t, sealer, clock)
		if cp1 == nil || cp1.Seq != 1 || len(cp1.Segments) != 2 {
			t.Fatalf("%+v", cp1)
		}
		var zero segment.Hash
		if cp1.PreviousChainRoot != zero || cp1.ChainRoot == zero || cp1.ChainRoot != cp1.ComputeChainRoot() {
			t.Fatal("first checkpoint must chain from the zero root")
		}
		// Segments are sealed in the order they were written, and every line
		// has an ingest sequence number with no gaps.
		a, b := cp1.Segments[0], cp1.Segments[1]
		pa, _ := segment.ParseKey(a.Key)
		pb, _ := segment.ParseKey(b.Key)
		if pa.ID >= pb.ID || a.FirstIngestSeq != 1 || a.LastIngestSeq != 3 || b.FirstIngestSeq != 4 || b.LastIngestSeq != 6 {
			t.Fatalf("order or sequence wrong: %+v %+v", a, b)
		}
		if count(t, d, tenant, "segments") != 2 || count(t, d, tenant, "checkpoints") != 1 || count(t, d, tenant, "sealed_events") != 6 || count(t, d, tenant, "duplicates") != 0 {
			t.Fatal("database rows do not match the checkpoint")
		}
		// The checkpoint is in the evidence log and in the customer's anchor.
		key := segment.CheckpointKey(tenant, 1)
		inLog, err1 := env.Evidence.Get(ctx, key)
		inAnchor, err2 := env.Anchor.Get(ctx, key)
		if err1 != nil || err2 != nil || string(inLog) != string(inAnchor) {
			t.Fatalf("checkpoint copies: %v %v", err1, err2)
		}
		parsed, err := seal.ParseCheckpoint(inLog)
		if err != nil || parsed.ChainRoot != cp1.ChainRoot {
			t.Fatalf("%v", err)
		}

		// Nothing new: no checkpoint.
		if cp := env.Seal(t, sealer, clock); cp != nil {
			t.Fatalf("empty pass made checkpoint %d", cp.Seq)
		}

		// More events chain onto the first checkpoint.
		env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 4, 2))
		cp2 := env.Seal(t, sealer, clock)
		if cp2 == nil || cp2.Seq != 2 || cp2.PreviousChainRoot != cp1.ChainRoot || cp2.Segments[0].FirstIngestSeq != 7 {
			t.Fatalf("%+v", cp2)
		}
		r := env.Verify(t)
		if !r.OK() || r.Checkpoints != 2 || r.Segments != 4 || r.Events != 8 || r.ChainRoot != cp2.ChainRoot.String() || len(r.Unsealed) != 0 {
			t.Fatalf("%+v", r)
		}
	})
}

// A batch sent twice appears once after sealing: the duplicates stay in the
// immutable segment and are marked.
func TestDuplicates(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		srv := env.Ingest(t, clock)
		sealer := env.Sealer(clock)
		tenant := env.Tenant.ID

		batch := testkit.Events(t, tenant, "pod-1", 1, 4)
		env.Send(t, srv, batch)
		env.Send(t, srv, batch) // the acknowledgement was lost; the collector resent
		cp := env.Seal(t, sealer, clock)
		if cp == nil || len(cp.Segments) != 4 {
			t.Fatalf("%+v", cp)
		}
		marked := 0
		for i, s := range cp.Segments {
			marked += len(s.Duplicates)
			if i < 2 && len(s.Duplicates) != 0 {
				t.Fatalf("first sighting marked as duplicate: %+v", s)
			}
			if i >= 2 && len(s.Duplicates) != int(s.Lines) {
				t.Fatalf("resent segment not fully marked: %+v", s)
			}
		}
		if marked != 4 || count(t, d, tenant, "sealed_events") != 4 || count(t, d, tenant, "duplicates") != 4 {
			t.Fatalf("marked %d", marked)
		}

		// A resend that arrives after the first copy was sealed is marked too.
		env.Send(t, srv, batch[:2])
		cp2 := env.Seal(t, sealer, clock)
		for _, s := range cp2.Segments {
			if len(s.Duplicates) != int(s.Lines) {
				t.Fatalf("late resend not marked: %+v", s)
			}
		}
		r := env.Verify(t)
		if !r.OK() || r.Events != 10 || r.Duplicates != 6 {
			t.Fatalf("%+v", r)
		}
	})
}

// The sealer's tables are a view: with an empty database they are rebuilt
// from the checkpoints in the evidence log, and sealing carries on.
func TestRebuildFromEvidence(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		srv := env.Ingest(t, clock)
		sealer := env.Sealer(clock)
		tenant := env.Tenant.ID

		batch := testkit.Events(t, tenant, "pod-1", 1, 4)
		env.Send(t, srv, batch)
		env.Seal(t, sealer, clock)
		env.Send(t, srv, batch[:2]) // duplicates, so the rebuild must restore the marks
		env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 3, 2))
		cp2 := env.Seal(t, sealer, clock)

		before := map[string]int{}
		tables := []string{"segments", "checkpoints", "sealed_events", "duplicates"}
		for _, table := range tables {
			before[table] = count(t, d, tenant, table)
		}
		// Lose the views. The control plane (the tenant) stays.
		err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			for _, table := range tables {
				if _, err := tx.Exec(ctx, `delete from `+table+` where tenant_id = ?`, tenant); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		fresh := env.Sealer(clock) // a new process
		if cp := env.Seal(t, fresh, clock); cp != nil {
			t.Fatalf("rebuild sealed something new: %+v", cp)
		}
		for _, table := range tables {
			if got := count(t, d, tenant, table); got != before[table] {
				t.Errorf("%s: %d rows after rebuild, %d before", table, got, before[table])
			}
		}
		env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 4, 2))
		cp3 := env.Seal(t, fresh, clock)
		if cp3 == nil || cp3.Seq != 3 || cp3.PreviousChainRoot != cp2.ChainRoot {
			t.Fatalf("sealing did not carry on from the rebuilt chain: %+v", cp3)
		}
		if r := env.Verify(t); !r.OK() || r.Checkpoints != 3 {
			t.Fatalf("%+v", r)
		}
	})
}

// A checkpoint written just before a crash is in the evidence log but not in
// the database. The next pass takes it in rather than writing a second one.
func TestCrashAfterCheckpointWrite(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	srv := env.Ingest(t, clock)
	tenant := env.Tenant.ID
	env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 1, 2))

	// Seal, then make the database forget the commit, as if the process had
	// died between writing the checkpoint and committing.
	sealer := env.Sealer(clock)
	cp := env.Seal(t, sealer, clock)
	if cp == nil {
		t.Fatal("nothing sealed")
	}
	d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		for _, table := range []string{"segments", "checkpoints", "sealed_events"} {
			tx.Exec(ctx, `delete from `+table+` where tenant_id = ?`, tenant)
		}
		return nil
	})
	again := env.Seal(t, env.Sealer(clock), clock)
	if again != nil {
		t.Fatalf("a second checkpoint was written for the same segments: %+v", again)
	}
	keys, _ := env.Evidence.List(ctx, segment.CheckpointPrefix(tenant))
	if len(keys) != 1 || count(t, d, tenant, "checkpoints") != 1 || count(t, d, tenant, "segments") != 2 {
		t.Fatalf("%v", keys)
	}
	if r := env.Verify(t); !r.OK() {
		t.Fatalf("%+v", r)
	}
}

// If the checkpoint cannot be written to the evidence log, nothing is sealed
// and the next pass does the same work again.
func TestCheckpointWriteFails(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, tenant, "pod-1", 1, 2))

	failing := &testkit.FailingStore{Store: env.Evidence}
	sealer := env.Sealer(clock)
	sealer.Evidence = failing
	failing.FailNext(1)
	clock.Advance(2 * time.Second)
	if cp, err := sealer.SealTenant(ctx, tenant); err == nil {
		t.Fatalf("sealed without storing the checkpoint: %+v", cp)
	}
	for _, table := range []string{"segments", "checkpoints", "sealed_events"} {
		if n := count(t, d, tenant, table); n != 0 {
			t.Fatalf("%s has %d rows after a failed seal", table, n)
		}
	}
	cp, err := sealer.SealTenant(ctx, tenant)
	if err != nil || cp == nil || cp.Seq != 1 || len(cp.Segments) != 2 {
		t.Fatalf("%+v %v", cp, err)
	}
}

// A failed copy to the customer's storage does not undo the seal; it is
// retried on the next pass.
func TestAnchorRetry(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, tenant, "pod-1", 1, 2))

	failing := &testkit.FailingStore{Store: env.Anchor}
	sealer := env.Sealer(clock)
	sealer.Anchor = failing
	failing.FailNext(1)
	cp := env.Seal(t, sealer, clock)
	if cp == nil {
		t.Fatal("anchor failure stopped the seal")
	}
	key := segment.CheckpointKey(tenant, 1)
	if _, err := env.Anchor.Get(ctx, key); err == nil {
		t.Fatal("anchor has the checkpoint although the write failed")
	}
	if env.Seal(t, sealer, clock) != nil {
		t.Fatal("retry pass sealed something")
	}
	if _, err := env.Anchor.Get(ctx, key); err != nil {
		t.Fatalf("anchor copy not retried: %v", err)
	}
	var pending int
	d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from checkpoints where anchored_at is null`).Scan(&pending)
	})
	if pending != 0 {
		t.Fatal("checkpoint still marked as not anchored")
	}
}

// An anchor that already holds a different checkpoint under the same number
// is never overwritten or silently accepted.
func TestAnchorConflict(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, tenant, "pod-1", 1, 2))
	if err := env.Anchor.Put(ctx, segment.CheckpointKey(tenant, 1), []byte(`{"forged":true}`)); err != nil {
		t.Fatal(err)
	}
	sealer := env.Sealer(clock)
	env.Seal(t, sealer, clock)
	got, _ := env.Anchor.Get(ctx, segment.CheckpointKey(tenant, 1))
	if string(got) != `{"forged":true}` {
		t.Fatal("anchor object was replaced")
	}
	if r := env.Verify(t); r.OK() {
		t.Fatal("verification passed against a forged anchor checkpoint")
	}
}

// A segment that cannot be read is left unsealed and does not stall the
// chain. The verifier reports it.
func TestUnreadableSegment(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	srv := env.Ingest(t, clock)
	env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 1, 2))

	garbage, _ := segment.Key(tenant, "control", contract.NewUUIDv7(clock.Now()))
	env.Evidence.Put(ctx, garbage, []byte("this is not a segment"))

	other := env.AddTenant(t, "beta")
	foreign := testkit.Events(t, other.ID, "pod-9", 1, 1)
	line, _ := contract.Canonicalize(foreign[0])
	data, _ := segment.Encode([][]byte{line})
	wrongTenant, _ := segment.Key(tenant, "control", contract.NewUUIDv7(clock.Now()))
	env.Evidence.Put(ctx, wrongTenant, data)

	notASegment := segment.Prefix(tenant) + "control/readme.txt"
	env.Evidence.Put(ctx, notASegment, []byte("x"))

	sealer := env.Sealer(clock)
	cp := env.Seal(t, sealer, clock)
	if cp == nil || len(cp.Segments) != 2 {
		t.Fatalf("readable segments were not sealed: %+v", cp)
	}
	if count(t, d, tenant, "sealed_events") != 2 {
		t.Fatal("an unreadable segment left rows behind")
	}
	r := env.Verify(t)
	if !r.OK() || len(r.Unsealed) != 3 {
		t.Fatalf("want three unsealed objects reported: %+v", r)
	}
	// It stays unsealed on later passes and later segments still seal.
	env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 2, 2))
	if cp := env.Seal(t, sealer, clock); cp == nil || cp.Seq != 2 || len(cp.Segments) != 2 {
		t.Fatalf("%+v", cp)
	}
}

// A checkpoint in the evidence log that the tenant's key did not sign is not
// taken in.
func TestForgedCheckpointInEvidence(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, tenant, "pod-1", 1, 2))
	cp := env.Seal(t, env.Sealer(clock), clock)

	forged := *cp
	forged.Seq = 2
	forged.PreviousChainRoot = cp.ChainRoot
	forged.Segments = nil
	forged.ChainRoot = forged.ComputeChainRoot()
	file, _ := forged.Marshal() // carries the signature of checkpoint 1
	env.Evidence.Put(ctx, segment.CheckpointKey(tenant, 2), file)

	clock.Advance(2 * time.Second)
	_, err := env.Sealer(clock).SealTenant(ctx, tenant)
	if err == nil || !strings.Contains(err.Error(), "signature does not match") {
		t.Fatalf("forged checkpoint: %v", err)
	}
	if count(t, d, tenant, "checkpoints") != 1 {
		t.Fatal("forged checkpoint reached the database")
	}
}

// Each tenant has its own chain and its own key.
func TestTenantsAreSeparate(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		beta := env.AddTenant(t, "beta")
		env.Send(t, env.Ingest(t, clock), testkit.Events(t, env.Tenant.ID, "pod-1", 1, 2))

		sealer := env.Sealer(clock)
		clock.Advance(2 * time.Second)
		sealer.Pass(ctx)
		if count(t, d, env.Tenant.ID, "checkpoints") != 1 || count(t, d, beta.ID, "checkpoints") != 0 {
			t.Fatal("a pass should seal the tenant with data and leave the other alone")
		}
		if keys, _ := env.Evidence.List(ctx, "t/"+beta.ID+"/"); len(keys) != 0 {
			t.Fatalf("objects written for a tenant with no events: %v", keys)
		}
		pa, _ := env.Signer.PublicKey(ctx, env.Tenant.ID)
		pb, _ := env.Signer.PublicKey(ctx, beta.ID)
		if seal.KeyID(pa) == seal.KeyID(pb) {
			t.Fatal("tenants share a signing key")
		}
	})
}

// A normal pass lists only recent hours; a full scan finds anything older.
func TestLookbackAndFullScan(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	srv := env.Ingest(t, clock)
	sealer := env.Sealer(clock)
	sealer.FullScanEvery = 3

	env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 1, 2))
	if env.Seal(t, sealer, clock) == nil { // pass 0: full scan
		t.Fatal("first pass sealed nothing")
	}
	env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 2, 2))
	clock.Advance(5 * time.Hour)                     // now older than the lookback
	if cp := env.Seal(t, sealer, clock); cp != nil { // pass 1: recent hours only
		t.Fatalf("a recent-hours pass found a five-hour-old segment: %+v", cp)
	}
	env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 3, 2))
	if cp := env.Seal(t, sealer, clock); cp == nil || len(cp.Segments) != 2 { // pass 2: recent
		t.Fatalf("recent segments not sealed: %+v", cp)
	}
	if cp := env.Seal(t, sealer, clock); cp == nil || len(cp.Segments) != 2 { // pass 3: full scan
		t.Fatalf("the full scan did not find the old segments: %+v", cp)
	}
	if r := env.Verify(t); !r.OK() || len(r.Unsealed) != 0 || r.Events != 6 {
		t.Fatalf("%+v", r)
	}
}

func TestRunStopsWithContext(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, env.Tenant.ID, "pod-1", 1, 2))
	clock.Advance(2 * time.Second)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- env.Sealer(clock).Run(runCtx, 10*time.Millisecond) }()
	deadline := time.After(5 * time.Second)
	for count(t, d, env.Tenant.ID, "checkpoints") == 0 {
		select {
		case <-deadline:
			t.Fatal("the running sealer sealed nothing")
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sealer did not stop")
	}
}

func TestFileSigner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s, err := seal.NewFileSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.Create("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("tenant-a"); err == nil || !strings.Contains(err.Error(), "already has a signing key") {
		t.Fatalf("a signing key was replaced: %v", err)
	}
	info, _ := os.Stat(filepath.Join(dir, "tenant-a.key"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", info.Mode())
	}
	sig, keyID, err := s.Sign(ctx, "tenant-a", []byte("message"))
	if err != nil || keyID != seal.KeyID(pub) || !strings.HasPrefix(keyID, "ed25519:") || len(keyID) != 24 {
		t.Fatalf("%q %v", keyID, err)
	}
	cp := &seal.Checkpoint{Tenant: "t", Seq: 1, SignedAt: "now", KeyID: keyID}
	msg, _ := cp.SigningBytes()
	cp.Signature, _, _ = s.Sign(ctx, "tenant-a", msg)
	if err := cp.Verify(pub); err != nil {
		t.Fatal(err)
	}
	_ = sig
	got, err := s.PublicKey(ctx, "tenant-a")
	if err != nil || !got.Equal(pub) {
		t.Fatal("public key does not match the created key")
	}
	if _, _, err := s.Sign(ctx, "tenant-b", []byte("m")); err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"", "../escape", "a/b", "dot.ted"} {
		if _, err := s.Create(bad); err == nil {
			t.Errorf("tenant id %q accepted", bad)
		}
	}
	os.WriteFile(filepath.Join(dir, "tenant-c.key"), []byte("not hex"), 0o600)
	if _, err := s.PublicKey(ctx, "tenant-c"); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("%v", err)
	}
	decoded, err := seal.DecodePublicKey(seal.EncodePublicKey(pub))
	if err != nil || !decoded.Equal(pub) {
		t.Fatal("public key does not round trip")
	}
	for _, bad := range []string{"", "zz", "abcd"} {
		if _, err := seal.DecodePublicKey([]byte(bad)); err == nil {
			t.Errorf("public key %q accepted", bad)
		}
	}
}

func TestCheckpointFormat(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	batch := testkit.Events(t, env.Tenant.ID, "pod-1", 1, 2)
	srv := env.Ingest(t, clock)
	env.Send(t, srv, batch)
	env.Send(t, srv, batch)
	cp := env.Seal(t, env.Sealer(clock), clock)
	pub, _ := env.Signer.PublicKey(ctx, env.Tenant.ID)

	file, err := cp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// The file is canonical JSON: the same checkpoint is always the same bytes.
	v, _ := contract.ParseJSON(file)
	canon, _ := contract.Canonicalize(v)
	if string(canon) != string(file) {
		t.Fatal("checkpoint file is not canonical JSON")
	}
	back, err := seal.ParseCheckpoint(file)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Marshal()
	if string(again) != string(file) || back.Verify(pub) != nil {
		t.Fatal("checkpoint does not round trip")
	}
	if len(back.Segments[2].Duplicates) == 0 {
		t.Fatal("duplicate marks lost in the file")
	}

	// Any change to a signed field breaks the signature.
	changes := map[string]func(c *seal.Checkpoint){
		"tenant":     func(c *seal.Checkpoint) { c.Tenant = "someone-else" },
		"seq":        func(c *seal.Checkpoint) { c.Seq++ },
		"signed_at":  func(c *seal.Checkpoint) { c.SignedAt = "2020-01-01T00:00:00Z" },
		"chain_root": func(c *seal.Checkpoint) { c.ChainRoot[0] ^= 1 },
		"previous":   func(c *seal.Checkpoint) { c.PreviousChainRoot[0] ^= 1 },
		"segment":    func(c *seal.Checkpoint) { c.Segments[0].Key += "x" },
		"tree_root":  func(c *seal.Checkpoint) { c.Segments[0].TreeRoot[0] ^= 1 },
		"lines":      func(c *seal.Checkpoint) { c.Segments[0].Lines++ },
		"duplicates": func(c *seal.Checkpoint) { c.Segments[0].Duplicates = []int64{1} },
		"signature":  func(c *seal.Checkpoint) { c.Signature[0] ^= 1 },
	}
	for name, change := range changes {
		c, _ := seal.ParseCheckpoint(file)
		change(c)
		if c.Verify(pub) == nil {
			t.Errorf("changing %s kept the signature valid", name)
		}
	}
	otherSigner, _ := seal.NewFileSigner(t.TempDir())
	otherPub, _ := otherSigner.Create("x")
	if err := back.Verify(otherPub); err == nil || !strings.Contains(err.Error(), "signed by key") {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := (&seal.Checkpoint{}).Marshal(); err == nil {
		t.Error("an unsigned checkpoint was written")
	}

	text := string(file)
	bad := map[string]string{
		"not json":         "{",
		"extra top key":    strings.Replace(text, `{"checkpoint":`, `{"added":1,"checkpoint":`, 1),
		"no signature":     `{"checkpoint":{}}`,
		"signature form":   strings.Replace(text, `"signature":"`, `"signature":"zz`, 1),
		"version":          strings.Replace(text, `"version":1`, `"version":2`, 1),
		"missing tenant":   strings.Replace(text, `"tenant":"`+env.Tenant.ID+`"`, `"tenant":""`, 1),
		"seq not a number": strings.Replace(text, `"seq":1`, `"seq":"1"`, 1),
		"bad root":         strings.Replace(text, `"chain_root":"`, `"chain_root":"zz`, 1),
		"segments form":    strings.Replace(text, `"segments":[`, `"segments":"x","was":[`, 1),
		"duplicate range":  strings.Replace(text, `"duplicates":[1]`, `"duplicates":[99]`, 1),
	}
	for name, content := range bad {
		if content == text {
			t.Fatalf("%s: the fixture did not change", name)
		}
		if _, err := seal.ParseCheckpoint([]byte(content)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
