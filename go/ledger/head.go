package ledger

import (
	"errors"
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

// ErrHeadState means a stored head is inconsistent and must not be used.
var ErrHeadState = errors.New("ledger: inconsistent head state")

// State returns a copy of the head in its persisted form.
func (h *Head) State() HeadState {
	s := HeadState{Tenant: h.Tenant, NextSeq: h.NextSeq, HeadHash: append([]byte{}, h.Hash[:]...)}
	for _, x := range h.Range.Hashes() {
		s.CompactRange = append(s.CompactRange, append([]byte{}, x[:]...))
	}
	return s
}

// RestoreHead rebuilds a Head from a stored ledger_head row. It rejects
// states that cannot be right: a bad tenant, hashes that are not 32 bytes, a
// range whose length is not popcount(next_seq), a non-zero head on an empty
// chain, or (for an odd size, where the last range hash is the last leaf) a
// head hash that differs from it.
func RestoreHead(s HeadState) (*Head, error) {
	if !reTenant.MatchString(s.Tenant) || s.NextSeq > MaxSafeInteger || len(s.HeadHash) != len(Hash{}) {
		return nil, ErrHeadState
	}
	if len(s.CompactRange) != bits.OnesCount64(s.NextSeq) {
		return nil, ErrHeadState
	}
	var head Hash
	copy(head[:], s.HeadHash)
	hashes := make([]Hash, len(s.CompactRange))
	for i, b := range s.CompactRange {
		if len(b) != len(Hash{}) {
			return nil, ErrHeadState
		}
		copy(hashes[i][:], b)
	}
	if s.NextSeq == 0 && head != ZeroHash {
		return nil, ErrHeadState
	}
	if s.NextSeq%2 == 1 && hashes[len(hashes)-1] != head {
		return nil, ErrHeadState
	}
	r, err := NewCompactRange(s.NextSeq, hashes)
	if err != nil {
		return nil, ErrHeadState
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
