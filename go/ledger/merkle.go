package ledger

import (
	"crypto/sha256"
	"errors"
	"math/bits"
)

// EmptyRoot is the RFC 6962 root of an empty tree: SHA-256("").
var EmptyRoot = Hash(sha256.Sum256(nil))

// CompactRange holds the roots of the perfect subtrees covering leaves
// [0, size), largest first: at most 64 hashes (design §6.3, §7.5, PC-11).
// Appending a leaf costs O(log n) hashing; no older leaf is needed.
type CompactRange struct {
	size   uint64
	hashes []Hash
}

// NewCompactRange restores a range from stored hashes (ledger_head.compact_range
// or a checkpoint). The number of hashes must equal the popcount of size.
func NewCompactRange(size uint64, hashes []Hash) (CompactRange, error) {
	if len(hashes) != bits.OnesCount64(size) {
		return CompactRange{}, errors.New("ledger: compact range does not match tree size")
	}
	return CompactRange{size: size, hashes: append([]Hash{}, hashes...)}, nil
}

// Size is the number of leaves covered.
func (c *CompactRange) Size() uint64 { return c.size }

// Hashes returns a copy of the subtree roots, left to right.
func (c *CompactRange) Hashes() []Hash { return append([]Hash{}, c.hashes...) }

// Append adds one leaf (an entry hash) on the right.
func (c *CompactRange) Append(leaf Hash) {
	c.hashes = append(c.hashes, leaf)
	// Each trailing 1 bit of the old size is a same-height subtree to merge.
	for s := c.size; s&1 == 1; s >>= 1 {
		n := len(c.hashes)
		c.hashes = append(c.hashes[:n-2], NodeHash(c.hashes[n-2], c.hashes[n-1]))
	}
	c.size++
}

// Root is the RFC 6962 Merkle tree hash of all leaves appended so far.
func (c *CompactRange) Root() Hash {
	if len(c.hashes) == 0 {
		return EmptyRoot
	}
	r := c.hashes[len(c.hashes)-1]
	for i := len(c.hashes) - 2; i >= 0; i-- {
		r = NodeHash(c.hashes[i], r)
	}
	return r
}

// MerkleRoot computes the RFC 6962 root of leaves directly (for tests and
// for verifying archived segments).
func MerkleRoot(leaves []Hash) Hash {
	var c CompactRange
	for _, l := range leaves {
		c.Append(l)
	}
	return c.Root()
}
