package segment

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Hash is a SHA-256 digest.
type Hash [sha256.Size]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// ParseHash reads a digest from lowercase hex.
func ParseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		return h, errors.New("not a SHA-256 digest in hex")
	}
	copy(h[:], b)
	return h, nil
}

// The three inputs are domain-separated by a leading byte, as RFC 6962 does,
// so a leaf can never be passed off as an interior node or a chain link.
const (
	tagLeaf  = 0x00
	tagNode  = 0x01
	tagChain = 0x02
)

// LeafHash is the hash of one segment line.
func LeafHash(line []byte) Hash {
	h := sha256.New()
	h.Write([]byte{tagLeaf})
	h.Write(line)
	var out Hash
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r Hash) Hash {
	h := sha256.New()
	h.Write([]byte{tagNode})
	h.Write(l[:])
	h.Write(r[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// TreeRoot is the Merkle tree root over a segment's leaves, built as RFC 6962
// defines: split at the largest power of two below the count.
func TreeRoot(leaves []Hash) (Hash, error) {
	if len(leaves) == 0 {
		return Hash{}, errors.New("a hash tree needs at least one leaf")
	}
	return subtree(leaves), nil
}

func subtree(leaves []Hash) Hash {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return nodeHash(subtree(leaves[:k]), subtree(leaves[k:]))
}

// RootOfLines hashes each line and returns the tree root.
func RootOfLines(lines [][]byte) (Hash, error) {
	leaves := make([]Hash, len(lines))
	for i, l := range lines {
		leaves[i] = LeafHash(l)
	}
	return TreeRoot(leaves)
}

// ChainRoot links a segment into the tenant's chain:
// root = H(previous_root, tree_root, segment_key).
func ChainRoot(previous, treeRoot Hash, segmentKey string) Hash {
	h := sha256.New()
	h.Write([]byte{tagChain})
	h.Write(previous[:])
	h.Write(treeRoot[:])
	h.Write([]byte(segmentKey))
	var out Hash
	h.Sum(out[:0])
	return out
}

// InclusionProof returns the audit path for leaf index (from 0) in a tree of
// the given leaves, as RFC 6962 defines it: the sibling hashes from the leaf
// up to the root. With the leaf it is enough to recompute the root.
func InclusionProof(leaves []Hash, index int) ([]Hash, error) {
	if index < 0 || index >= len(leaves) {
		return nil, errors.New("leaf index is outside the tree")
	}
	return path(leaves, index), nil
}

func path(leaves []Hash, index int) []Hash {
	if len(leaves) == 1 {
		return nil
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	if index < k {
		return append(path(leaves[:k], index), subtree(leaves[k:]))
	}
	return append(path(leaves[k:], index-k), subtree(leaves[:k]))
}

// RootFromProof recomputes the tree root from one leaf, its index, the tree
// size and its audit path. It fails if the path does not fit the tree.
func RootFromProof(leaf Hash, index, size int, proof []Hash) (Hash, error) {
	if index < 0 || size < 1 || index >= size {
		return Hash{}, errors.New("leaf index is outside the tree")
	}
	root, rest, err := climb(leaf, index, size, proof)
	if err != nil {
		return Hash{}, err
	}
	if len(rest) != 0 {
		return Hash{}, errors.New("inclusion proof is longer than the tree is deep")
	}
	return root, nil
}

// climb mirrors path: it consumes the proof from the leaf upwards.
func climb(leaf Hash, index, size int, proof []Hash) (Hash, []Hash, error) {
	if size == 1 {
		return leaf, proof, nil
	}
	k := 1
	for k*2 < size {
		k *= 2
	}
	var sub Hash
	var rest []Hash
	var err error
	if index < k {
		sub, rest, err = climb(leaf, index, k, proof)
	} else {
		sub, rest, err = climb(leaf, index-k, size-k, proof)
	}
	if err != nil {
		return Hash{}, nil, err
	}
	if len(rest) == 0 {
		return Hash{}, nil, errors.New("inclusion proof is shorter than the tree is deep")
	}
	if index < k {
		return nodeHash(sub, rest[0]), rest[1:], nil
	}
	return nodeHash(rest[0], sub), rest[1:], nil
}
