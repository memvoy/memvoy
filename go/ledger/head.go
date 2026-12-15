package ledger

import (
	"errors"
	"fmt"
	"math/bits"
)

// HeadState is the persisted form of a Head: exactly the ledger_head row
// (design §6.3). CompactRange holds 32-byte hashes, largest subtree first,
// as stored in the bytea[] column.
type HeadState struct {
	Tenant       string
	NextSeq      uint64
	HeadHash     []byte
	CompactRange [][]byte
}

// LastEntry is the newest ledger_entry row (seq and entry_hash), read in the
// same transaction as ledger_head so the cached head can be cross-checked.
type LastEntry struct {
	Seq       uint64
	EntryHash []byte
}

// ErrHeadState means a stored head is inconsistent and must not be used.
// Wrapped errors carry a fixed reason, never stored values.
var ErrHeadState = errors.New("ledger: inconsistent head state")

func headErr(reason string) error { return fmt.Errorf("%w: %s", ErrHeadState, reason) }

// State returns a copy of the head in its persisted form.
func (h *Head) State() HeadState {
	// An empty, non-nil slice: a nil one would be sent to Postgres as NULL,
	// and compact_range is NOT NULL.
	s := HeadState{Tenant: h.Tenant, NextSeq: h.NextSeq, HeadHash: append([]byte{}, h.Hash[:]...), CompactRange: [][]byte{}}
	for _, x := range h.Range.Hashes() {
		s.CompactRange = append(s.CompactRange, append([]byte{}, x[:]...))
	}
	return s
}

// RestoreHead rebuilds a Head from a stored ledger_head row and the newest
// ledger_entry row (nil only for an empty chain). ledger_head is a cache
// (§6.3), so it is checked against the entry it claims to follow: last.seq
// must be next_seq-1 and last.entry_hash must equal head_hash. It also
// rejects a bad tenant, hashes that are not 32 bytes, a range whose length is
// not popcount(next_seq), and a zero head on a non-empty chain.
func RestoreHead(s HeadState, last *LastEntry) (*Head, error) {
	switch {
	case !reTenant.MatchString(s.Tenant):
		return nil, headErr("tenant")
	case s.NextSeq > MaxSafeInteger:
		return nil, headErr("next_seq out of range")
	case len(s.HeadHash) != len(Hash{}):
		return nil, headErr("head hash length")
	case len(s.CompactRange) != bits.OnesCount64(s.NextSeq):
		return nil, headErr("range length")
	}
	var head Hash
	copy(head[:], s.HeadHash)
	hashes := make([]Hash, len(s.CompactRange))
	for i, b := range s.CompactRange {
		if len(b) != len(Hash{}) {
			return nil, headErr("range hash length")
		}
		copy(hashes[i][:], b)
	}
	if s.NextSeq == 0 {
		if head != ZeroHash || last != nil {
			return nil, headErr("empty chain with a head")
		}
		return &Head{Tenant: s.Tenant, Range: CompactRange{}}, nil
	}
	switch {
	case head == ZeroHash:
		return nil, headErr("zero head on a non-empty chain")
	case last == nil:
		return nil, headErr("no last entry for a non-empty chain")
	case last.Seq != s.NextSeq-1:
		return nil, headErr("last entry seq")
	case len(last.EntryHash) != len(Hash{}) || Hash(last.EntryHash) != head:
		return nil, headErr("head hash differs from last entry")
	case s.NextSeq%2 == 1 && hashes[len(hashes)-1] != head:
		return nil, headErr("range does not end with the head")
	}
	r, err := NewCompactRange(s.NextSeq, hashes)
	if err != nil {
		return nil, headErr("range length")
	}
	return &Head{Tenant: s.Tenant, NextSeq: s.NextSeq, Hash: head, Range: r}, nil
}

// Clone returns an independent copy. The sequencer appends a transaction's
// entries to a clone and keeps it only after COMMIT succeeds (§8.4), so a
// rollback leaves the original head untouched.
func (h *Head) Clone() *Head {
	c := *h
	c.Range = CompactRange{size: h.Range.size, hashes: h.Range.Hashes()}
	return &c
}
