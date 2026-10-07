package verify_test

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/verify"
)

var ctx = context.Background()

// sealed returns an environment with two checkpoints over four segments.
func sealed(t *testing.T) (*testkit.Env, []*seal.Checkpoint) {
	t.Helper()
	env := testkit.NewEnv(t, testkit.SQLite(t))
	clock := testkit.NewClock()
	srv := env.Ingest(t, clock)
	sealer := env.Sealer(clock)
	env.Send(t, srv, testkit.Events(t, env.Tenant.ID, "pod-1", 1, 4))
	cp1 := env.Seal(t, sealer, clock)
	env.Send(t, srv, testkit.Events(t, env.Tenant.ID, "pod-1", 3, 4))
	cp2 := env.Seal(t, sealer, clock)
	if cp1 == nil || cp2 == nil {
		t.Fatal("setup did not seal")
	}
	return env, []*seal.Checkpoint{cp1, cp2}
}

// copyStore copies a directory store so a test can alter the copy.
func copyStore(t *testing.T, src *objstore.Dir) (*objstore.Dir, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "copy")
	dst, err := objstore.NewDir(root)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := src.List(ctx, "")
	for _, k := range keys {
		data, _ := src.Get(ctx, k)
		if err := dst.Put(ctx, k, data); err != nil {
			t.Fatal(err)
		}
	}
	return dst, root
}

// overwrite replaces a stored object the way someone with shell access would.
func overwrite(t *testing.T, root, key string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(key))
	os.Chmod(p, 0o644)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, o verify.Options) *verify.Report {
	t.Helper()
	r, err := verify.Run(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func wantProblem(t *testing.T, r *verify.Report, parts ...string) {
	t.Helper()
	if r.OK() {
		t.Fatalf("verification passed; want a problem containing %q", parts)
	}
	testkit.Contains(t, strings.Join(r.Problems, "\n"), parts...)
}

func TestPasses(t *testing.T) {
	env, cps := sealed(t)
	r := env.Verify(t)
	if !r.OK() || r.Checkpoints != 2 || r.Segments != 4 || r.Events != 8 || r.Duplicates != 0 || r.ChainRoot != cps[1].ChainRoot.String() {
		t.Fatalf("%+v", r)
	}
	// Every sealed line can be read back, in order, once it has verified.
	var lines int
	var first string
	dumped := run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: env.Evidence, EachLine: func(key string, line []byte) {
		if lines == 0 {
			first = key
		}
		lines++
		if !strings.Contains(string(line), env.Tenant.ID) {
			t.Errorf("line is not an event of this tenant: %s", line)
		}
	}})
	if !dumped.OK() || lines != 8 || first != cps[0].Segments[0].Key {
		t.Fatalf("%d lines, first from %s", lines, first)
	}
	// With the public key given directly, the published key is not needed.
	pub, _ := env.Signer.PublicKey(ctx, env.Tenant.ID)
	if r := run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: env.Evidence, PublicKey: pub}); !r.OK() {
		t.Fatalf("%+v", r)
	}
	// Segments accepted since the last checkpoint are reported, not failed.
	clock := testkit.NewClock()
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, env.Tenant.ID, "pod-1", 5, 2))
	if r := env.Verify(t); !r.OK() || len(r.Unsealed) != 2 {
		t.Fatalf("%+v", r)
	}
}

// Altering one byte of a segment makes verification fail and name the segment.
func TestAlteredSegment(t *testing.T) {
	env, cps := sealed(t)
	target := cps[1].Segments[0].Key
	evidence, root := copyStore(t, env.Evidence)
	data, _ := evidence.Get(ctx, target)
	lines, _ := segment.Decode(data)
	lines[0] = []byte(strings.Replace(string(lines[0]), "alice@example.test", "mallory@example.test", 1))
	altered, _ := segment.Encode(lines)
	overwrite(t, root, target, altered)

	r := run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: evidence})
	wantProblem(t, r, "segment "+target+" has been altered", "checkpoint 2")
	if len(r.Problems) != 1 {
		t.Fatalf("only the altered segment should be named: %v", r.Problems)
	}

	// A single flipped byte in the stored file is caught too.
	evidence, root = copyStore(t, env.Evidence)
	flipped := append([]byte{}, data...)
	flipped[len(flipped)-3] ^= 0x01
	overwrite(t, root, target, flipped)
	r = run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: evidence})
	wantProblem(t, r, target)

	// So are a line added, a line removed, and lines reordered.
	orig, _ := segment.Decode(data)
	for name, changed := range map[string][][]byte{
		"added":     append(append([][]byte{}, orig...), orig[0]),
		"removed":   orig[:len(orig)-1],
		"reordered": {orig[1], orig[0]},
	} {
		evidence, root = copyStore(t, env.Evidence)
		enc, _ := segment.Encode(changed)
		overwrite(t, root, target, enc)
		r = run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: evidence})
		wantProblem(t, r, "segment "+target+" has been altered")
		_ = name
	}
}

func TestMissingAndUnreadableSegments(t *testing.T) {
	env, cps := sealed(t)
	target := cps[0].Segments[1].Key
	evidence, root := copyStore(t, env.Evidence)
	os.Remove(filepath.Join(root, filepath.FromSlash(target)))
	r := run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: evidence})
	wantProblem(t, r, "segment "+target+" is missing", "checkpoint 1 sealed it")

	evidence, root = copyStore(t, env.Evidence)
	overwrite(t, root, target, []byte("garbage"))
	r = run(t, verify.Options{Tenant: env.Tenant.ID, Anchor: env.Anchor, Evidence: evidence})
	wantProblem(t, r, "segment "+target+" cannot be read")
}

func TestCheckpointProblems(t *testing.T) {
	env, cps := sealed(t)
	tenant := env.Tenant.ID
	key1, key2 := segment.CheckpointKey(tenant, 1), segment.CheckpointKey(tenant, 2)
	file2, _ := env.Anchor.Get(ctx, key2)

	alter := func(change func(root string)) *verify.Report {
		anchor, root := copyStore(t, env.Anchor)
		change(root)
		return run(t, verify.Options{Tenant: tenant, Anchor: anchor, Evidence: env.Evidence})
	}

	// A checkpoint edited after signing.
	r := alter(func(root string) {
		overwrite(t, root, key2, []byte(strings.Replace(string(file2), `"seq":2`, `"seq":2,"signed_at":"x"`, 1)))
	})
	wantProblem(t, r, "checkpoint 2")

	r = alter(func(root string) {
		edited := strings.Replace(string(file2), cps[1].Segments[0].Key, cps[1].Segments[0].Key[:len(cps[1].Segments[0].Key)-1]+"X", 1)
		overwrite(t, root, key2, []byte(edited))
	})
	wantProblem(t, r, "checkpoint 2", "signature does not match")

	// A checkpoint removed from the middle of the chain.
	r = alter(func(root string) { os.Remove(filepath.Join(root, filepath.FromSlash(key1))) })
	wantProblem(t, r, "checkpoint 1 is missing")

	// A file that is not a checkpoint.
	r = alter(func(root string) { overwrite(t, root, key1, []byte("{}")) })
	wantProblem(t, r, "checkpoint 1")

	// The anchor and the evidence log disagree, or the log lost its copy.
	evidence, root := copyStore(t, env.Evidence)
	os.Remove(filepath.Join(root, filepath.FromSlash(key2)))
	r = run(t, verify.Options{Tenant: tenant, Anchor: env.Anchor, Evidence: evidence})
	wantProblem(t, r, "checkpoint 2 is in the anchor but missing from the evidence log")
	evidence, root = copyStore(t, env.Evidence)
	file1, _ := env.Anchor.Get(ctx, key1)
	overwrite(t, root, key2, file1)
	r = run(t, verify.Options{Tenant: tenant, Anchor: env.Anchor, Evidence: evidence})
	wantProblem(t, r, "checkpoint 2 differs between the anchor and the evidence log")

	// Signed by a key other than the one given.
	otherSigner, _ := seal.NewFileSigner(t.TempDir())
	otherPub, _ := otherSigner.Create("x")
	r = run(t, verify.Options{Tenant: tenant, Anchor: env.Anchor, Evidence: env.Evidence, PublicKey: otherPub})
	wantProblem(t, r, "checkpoint 1", "signed by key")

	// The published key is missing, or is not a key.
	pub, _ := env.Signer.PublicKey(ctx, tenant)
	pubKey := segment.PublicKeyKey(tenant, seal.KeyID(pub))
	r = alter(func(root string) { os.Remove(filepath.Join(root, filepath.FromSlash(pubKey))) })
	wantProblem(t, r, "is not in the anchor", "--public-key")
	r = alter(func(root string) { overwrite(t, root, pubKey, []byte("not a key")) })
	wantProblem(t, r, "published public key")

	// No checkpoints at all, and a tenant that does not exist.
	empty, _ := objstore.NewDir(t.TempDir())
	wantProblem(t, run(t, verify.Options{Tenant: tenant, Anchor: empty, Evidence: env.Evidence}), "no checkpoints")
	wantProblem(t, run(t, verify.Options{Tenant: "nobody", Anchor: env.Anchor, Evidence: env.Evidence}), "no checkpoints")
}

// A valid-looking chain that the tenant's key signed but whose links are
// inconsistent is still refused.
func TestBrokenChain(t *testing.T) {
	env, cps := sealed(t)
	tenant := env.Tenant.ID
	resign := func(c seal.Checkpoint) []byte {
		msg, _ := c.SigningBytes()
		c.Signature, _, _ = env.Signer.Sign(ctx, tenant, msg)
		file, _ := c.Marshal()
		return file
	}
	put := func(c seal.Checkpoint) *verify.Report {
		anchor, root := copyStore(t, env.Anchor)
		overwrite(t, root, segment.CheckpointKey(tenant, 2), resign(c))
		return run(t, verify.Options{Tenant: tenant, Anchor: anchor, SegmentsDir: evidenceRoot(env)})
	}

	c := *cps[1]
	c.PreviousChainRoot[0] ^= 1
	c.ChainRoot = c.ComputeChainRoot()
	wantProblem(t, put(c), "checkpoint 2 does not follow checkpoint 1")

	c = *cps[1]
	c.ChainRoot[0] ^= 1
	wantProblem(t, put(c), "chain root does not match its own segment list")

	c = *cps[1]
	c.Segments = append([]seal.SegmentEntry{}, c.Segments...)
	c.Segments[0].FirstIngestSeq += 10
	c.Segments[0].LastIngestSeq += 10
	wantProblem(t, put(c), "ingest sequence")

	c = *cps[1]
	c.Segments = append(append([]seal.SegmentEntry{}, c.Segments...), cps[0].Segments[0])
	c.Segments[2].FirstIngestSeq, c.Segments[2].LastIngestSeq = 9, 10
	c.ChainRoot = c.ComputeChainRoot()
	wantProblem(t, put(c), "is sealed more than once")

	c = *cps[1]
	c.Tenant = "someone-else"
	wantProblem(t, put(c), "names tenant someone-else")
}

func evidenceRoot(env *testkit.Env) string {
	return strings.TrimPrefix(env.Evidence.Describe(), "file://")
}

// An auditor can copy the segments out, decompress them to read them, and
// check the copy.
func TestSegmentsDirectory(t *testing.T) {
	env, cps := sealed(t)
	tenant := env.Tenant.ID
	var all []seal.SegmentEntry
	for _, cp := range cps {
		all = append(all, cp.Segments...)
	}
	dec, _ := zstd.NewReader(nil)
	defer dec.Close()

	layouts := map[string]func(dir, key string, data []byte) string{
		"compressed, key folders": func(dir, key string, data []byte) string {
			p := filepath.Join(dir, filepath.FromSlash(key))
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, data, 0o644)
			return p
		},
		"compressed, flat": func(dir, key string, data []byte) string {
			p := filepath.Join(dir, path.Base(key))
			os.WriteFile(p, data, 0o644)
			return p
		},
		"plain, flat": func(dir, key string, data []byte) string {
			plain, _ := dec.DecodeAll(data, nil)
			p := filepath.Join(dir, strings.TrimSuffix(path.Base(key), ".zst"))
			os.WriteFile(p, plain, 0o644)
			return p
		},
		"plain, key folders": func(dir, key string, data []byte) string {
			plain, _ := dec.DecodeAll(data, nil)
			p := filepath.Join(dir, filepath.FromSlash(strings.TrimSuffix(key, ".zst")))
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, plain, 0o644)
			return p
		},
	}
	for name, place := range layouts {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var paths []string
			for _, e := range all {
				data, _ := env.Evidence.Get(ctx, e.Key)
				paths = append(paths, place(dir, e.Key, data))
			}
			o := verify.Options{Tenant: tenant, Anchor: env.Anchor, SegmentsDir: dir}
			if r := run(t, o); !r.OK() || r.Segments != 4 || r.Events != 8 {
				t.Fatalf("%+v", r)
			}
			if strings.HasPrefix(name, "plain") {
				// Change one character in one line.
				raw, _ := os.ReadFile(paths[2])
				os.WriteFile(paths[2], []byte(strings.Replace(string(raw), "transfer", "transfeR", 1)), 0o644)
				wantProblem(t, run(t, o), "segment "+all[2].Key+" has been altered")
				os.WriteFile(paths[2], []byte("no trailing newline"), 0o644)
				wantProblem(t, run(t, o), "segment "+all[2].Key+" cannot be read")
			}
			os.Remove(paths[1])
			wantProblem(t, run(t, o), "segment "+all[1].Key+" is missing")
		})
	}
}

func TestCannotRun(t *testing.T) {
	env, _ := sealed(t)
	for name, o := range map[string]verify.Options{
		"no tenant":   {Anchor: env.Anchor, Evidence: env.Evidence},
		"no anchor":   {Tenant: env.Tenant.ID, Evidence: env.Evidence},
		"no segments": {Tenant: env.Tenant.ID, Anchor: env.Anchor},
	} {
		if _, err := verify.Run(ctx, o); err == nil {
			t.Errorf("%s: ran", name)
		}
	}
}
