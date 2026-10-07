package segment

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

const tenant = "0199be00-0000-7000-8000-00000000ac3e"

func TestKeys(t *testing.T) {
	at := time.Date(2026, 10, 6, 14, 2, 0, 0, time.UTC)
	id := contract.NewUUIDv7(at)
	key, err := Key(tenant, "control", id)
	if err != nil {
		t.Fatal(err)
	}
	want := "t/" + tenant + "/seg/control/2026/10/06/14/" + id + ".jsonl.zst"
	if key != want {
		t.Fatalf("%s\nwant %s", key, want)
	}
	if !strings.HasPrefix(key, HourPrefix(tenant, "control", at.Add(40*time.Minute))) || !strings.HasPrefix(key, Prefix(tenant)) {
		t.Fatal("key is not under its prefixes")
	}
	p, err := ParseKey(key)
	if err != nil || p.Tenant != tenant || p.RetentionClass != "control" || p.ID != id || !p.Time.Equal(at) {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{
		"", "t/x/seg/control/2026/10/06/14/nope.jsonl.zst", key + ".tmp", strings.Replace(key, "/14/", "/15/", 1),
		strings.Replace(key, "/seg/", "/ckpt/", 1), "t/" + tenant + "/seg/control/" + id + ".jsonl.zst",
	} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := Key(tenant, "control", "not-a-uuid"); err == nil {
		t.Error("bad id accepted")
	}

	ck := CheckpointKey(tenant, 42)
	if ck != "t/"+tenant+"/ckpt/00000000000000000042.json" || !strings.HasPrefix(ck, CheckpointPrefix(tenant)) {
		t.Fatal(ck)
	}
	if CheckpointKey(tenant, 9) >= CheckpointKey(tenant, 10) {
		t.Fatal("checkpoint keys do not sort by sequence")
	}
	gotTenant, seq, err := ParseCheckpointKey(ck)
	if err != nil || gotTenant != tenant || seq != 42 {
		t.Fatalf("%s %d %v", gotTenant, seq, err)
	}
	if _, _, err := ParseCheckpointKey("t/x/ckpt/42.json"); err == nil {
		t.Error("unpadded checkpoint key accepted")
	}
	if k := PublicKeyKey(tenant, "ed25519:abcd"); k != "t/"+tenant+"/keys/ed25519-abcd.pub" {
		t.Fatal(k)
	}
}

func TestCodec(t *testing.T) {
	lines := [][]byte{[]byte(`{"a":1}`), []byte(`{"b":"é"}`), []byte(`{"c":[]}`)}
	data, err := Encode(lines)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	for i := range lines {
		if !bytes.Equal(got[i], lines[i]) {
			t.Fatalf("line %d changed", i)
		}
	}
	for name, bad := range map[string][][]byte{
		"none": nil, "empty line": {[]byte("a"), nil}, "newline": {[]byte("a\nb")},
	} {
		if _, err := Encode(bad); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	if _, err := Decode([]byte("not zstd")); err == nil {
		t.Error("garbage decoded")
	}
	flipped := append([]byte{}, data...)
	flipped[len(flipped)/2] ^= 0xff
	if out, err := Decode(flipped); err == nil && bytes.Equal(bytes.Join(out, nil), bytes.Join(lines, nil)) {
		t.Error("a flipped byte went unnoticed")
	}
	for name, plain := range map[string]string{"empty": "", "no final newline": "a\nb", "blank line": "a\n\nb\n"} {
		if _, err := SplitLines([]byte(plain)); err == nil {
			t.Errorf("%s: split", name)
		}
	}
	if got, err := SplitLines([]byte("a\nb\n")); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestHashTree(t *testing.T) {
	sum := func(parts ...[]byte) Hash {
		h := sha256.New()
		for _, p := range parts {
			h.Write(p)
		}
		var out Hash
		h.Sum(out[:0])
		return out
	}
	leaf := func(s string) Hash { return sum([]byte{0}, []byte(s)) }
	node := func(l, r Hash) Hash { return sum([]byte{1}, l[:], r[:]) }

	a, b, c, d, e := leaf("a"), leaf("b"), leaf("c"), leaf("d"), leaf("e")
	if LeafHash([]byte("a")) != a {
		t.Fatal("leaf hash is not SHA-256(0x00 || line)")
	}
	cases := []struct {
		leaves []Hash
		want   Hash
	}{
		{[]Hash{a}, a},
		{[]Hash{a, b}, node(a, b)},
		{[]Hash{a, b, c}, node(node(a, b), c)},
		{[]Hash{a, b, c, d}, node(node(a, b), node(c, d))},
		{[]Hash{a, b, c, d, e}, node(node(node(a, b), node(c, d)), e)},
	}
	for _, tc := range cases {
		got, err := TreeRoot(tc.leaves)
		if err != nil || got != tc.want {
			t.Errorf("%d leaves: wrong root", len(tc.leaves))
		}
	}
	if _, err := TreeRoot(nil); err == nil {
		t.Error("empty tree has a root")
	}
	// The published RFC 6962 value for an empty leaf.
	if got := LeafHash(nil).String(); got != "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d" {
		t.Fatalf("leaf hash of nothing is %s", got)
	}
	r1, _ := RootOfLines([][]byte{[]byte("a"), []byte("b")})
	r2, _ := RootOfLines([][]byte{[]byte("b"), []byte("a")})
	r3, _ := RootOfLines([][]byte{[]byte("ab")})
	if r1 != node(a, b) || r1 == r2 || r1 == r3 {
		t.Fatal("root does not depend on order and boundaries")
	}

	var zero Hash
	c1 := ChainRoot(zero, r1, "k1")
	if c1 != sum([]byte{2}, zero[:], r1[:], []byte("k1")) {
		t.Fatal("chain root is not SHA-256(0x02 || previous || tree_root || key)")
	}
	if c1 == ChainRoot(zero, r1, "k2") || c1 == ChainRoot(c1, r1, "k1") || c1 == ChainRoot(zero, r2, "k1") {
		t.Fatal("chain root ignores one of its inputs")
	}
	h, err := ParseHash(c1.String())
	if err != nil || h != c1 {
		t.Fatal("hash does not round trip through hex")
	}
	for _, bad := range []string{"", "zz", "abcd", strings.Repeat("0", 66)} {
		if _, err := ParseHash(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInclusionProofs(t *testing.T) {
	for size := 1; size <= 33; size++ {
		leaves := make([]Hash, size)
		for i := range leaves {
			leaves[i] = LeafHash([]byte{byte(i), byte(size)})
		}
		root, _ := TreeRoot(leaves)
		for i := range leaves {
			proof, err := InclusionProof(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			got, err := RootFromProof(leaves[i], i, size, proof)
			if err != nil || got != root {
				t.Fatalf("size %d leaf %d: root does not match (%v)", size, i, err)
			}
			// A proof is short: about log2 of the tree size.
			if len(proof) > 6 {
				t.Fatalf("size %d leaf %d: proof has %d hashes", size, i, len(proof))
			}
			// The wrong leaf, the wrong position, or a changed path gives a
			// different root or an error, never the right root.
			other := LeafHash([]byte("other"))
			if r, err := RootFromProof(other, i, size, proof); err == nil && r == root {
				t.Fatalf("size %d leaf %d: another leaf proved", size, i)
			}
			if size > 1 {
				j := (i + 1) % size
				if r, err := RootFromProof(leaves[i], j, size, proof); err == nil && r == root {
					t.Fatalf("size %d: leaf %d proved at position %d", size, i, j)
				}
				bad := append([]Hash{}, proof...)
				bad[0][0] ^= 1
				if r, err := RootFromProof(leaves[i], i, size, bad); err == nil && r == root {
					t.Fatalf("size %d leaf %d: a changed path proved", size, i)
				}
				if _, err := RootFromProof(leaves[i], i, size, proof[:len(proof)-1]); err == nil {
					t.Fatalf("size %d leaf %d: a short proof was accepted", size, i)
				}
			}
			if _, err := RootFromProof(leaves[i], i, size, append(append([]Hash{}, proof...), other)); err == nil {
				t.Fatalf("size %d leaf %d: a long proof was accepted", size, i)
			}
		}
	}
	leaves := []Hash{LeafHash([]byte("a"))}
	for _, bad := range []int{-1, 1} {
		if _, err := InclusionProof(leaves, bad); err == nil {
			t.Errorf("index %d accepted", bad)
		}
		if _, err := RootFromProof(leaves[0], bad, 1, nil); err == nil {
			t.Errorf("index %d accepted", bad)
		}
	}
	if _, err := RootFromProof(leaves[0], 0, 0, nil); err == nil {
		t.Error("an empty tree proved something")
	}
}
