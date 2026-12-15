package ledger

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// last returns the LastEntry for a head built by appendN.
func last(h *Head) *LastEntry {
	if h.NextSeq == 0 {
		return nil
	}
	return &LastEntry{Seq: h.NextSeq - 1, EntryHash: append([]byte{}, h.Hash[:]...)}
}

func TestHeadStateRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 7, 8, 50} {
		h, _, _, _ := appendN(t, n)
		r, err := RestoreHead(h.State(), last(h))
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if r.NextSeq != h.NextSeq || r.Hash != h.Hash || r.Range.Root() != h.Range.Root() || r.Tenant != h.Tenant {
			t.Fatalf("n=%d: restored head differs", n)
		}
	}
}

// A head restored mid-chain appends exactly like one that never stopped.
func TestRestoredHeadContinuesIdentically(t *testing.T) {
	full, es, hs, ps := appendN(t, 20)
	part, _, _, _ := appendN(t, 9)
	r, err := RestoreHead(part.State(), last(part))
	if err != nil {
		t.Fatal(err)
	}
	for i := 9; i < 20; i++ {
		e, h, err := r.Append(es[i].Kind, mustTime(t, es[i].At), es[i].Refs, es[i].SchemaVersion, ps[i])
		if err != nil {
			t.Fatal(err)
		}
		if h != hs[i] || e.PrevHash != es[i].PrevHash {
			t.Fatalf("seq %d differs after restore", i)
		}
	}
	if r.Range.Root() != full.Range.Root() || r.Hash != full.Hash {
		t.Fatal("final head differs")
	}
}

func TestCloneIsIndependent(t *testing.T) {
	h, _, _, ps := appendN(t, 5)
	before := h.State()
	c := h.Clone()
	if _, _, err := c.Append("tool.action", t0, nil, 1, ps[0]); err != nil {
		t.Fatal(err)
	}
	// Simulated failed COMMIT: the clone is dropped, the original is unchanged.
	after := h.State()
	if after.NextSeq != before.NextSeq || !bytes.Equal(after.HeadHash, before.HeadHash) || len(after.CompactRange) != len(before.CompactRange) {
		t.Fatal("appending to a clone changed the original")
	}
	for i := range before.CompactRange {
		if !bytes.Equal(before.CompactRange[i], after.CompactRange[i]) {
			t.Fatal("appending to a clone changed the original range")
		}
	}
	if c.NextSeq != 6 {
		t.Fatalf("clone next_seq = %d", c.NextSeq)
	}
}

func TestStateIsACopy(t *testing.T) {
	h, _, _, _ := appendN(t, 3)
	s := h.State()
	s.HeadHash[0] ^= 1
	s.CompactRange[0][0] ^= 1
	if h.State().HeadHash[0] == s.HeadHash[0] {
		t.Fatal("State aliases the head")
	}
}

func TestEmptyStateRangeIsNotNil(t *testing.T) {
	s := NewHead(tenant).State()
	if s.CompactRange == nil || len(s.CompactRange) != 0 {
		t.Fatalf("empty chain range = %#v, want non-nil empty slice (NOT NULL column)", s.CompactRange)
	}
	if _, err := RestoreHead(s, nil); err != nil {
		t.Fatalf("empty head rejected: %v", err)
	}
}

func TestRestoreHeadRejects(t *testing.T) {
	odd, _, _, _ := appendN(t, 5)   // 0b101: last range hash is the last leaf
	even, _, hs, _ := appendN(t, 6) // 0b110: last range hash is a subtree root
	tests := []struct {
		name   string
		h      *Head
		mutate func(*HeadState, **LastEntry)
		reason string
	}{
		{"bad tenant", odd, func(s *HeadState, _ **LastEntry) { s.Tenant = "acme" }, "tenant"},
		{"short head hash", odd, func(s *HeadState, _ **LastEntry) { s.HeadHash = s.HeadHash[:31] }, "head hash length"},
		{"range too long", odd, func(s *HeadState, _ **LastEntry) { s.CompactRange = append(s.CompactRange, make([]byte, 32)) }, "range length"},
		{"range too short", odd, func(s *HeadState, _ **LastEntry) { s.CompactRange = s.CompactRange[:1] }, "range length"},
		{"short range hash", odd, func(s *HeadState, _ **LastEntry) { s.CompactRange[0] = s.CompactRange[0][:16] }, "range hash length"},
		{"size above 2^53-1", odd, func(s *HeadState, _ **LastEntry) { s.NextSeq = MaxSafeInteger + 1 }, "next_seq out of range"},
		{"empty chain with head", odd, func(s *HeadState, l **LastEntry) { s.NextSeq, s.CompactRange, *l = 0, [][]byte{}, nil }, "empty chain with a head"},
		{"zero head", odd, func(s *HeadState, _ **LastEntry) { s.HeadHash = make([]byte, 32) }, "zero head on a non-empty chain"},
		{"no last entry", odd, func(_ *HeadState, l **LastEntry) { *l = nil }, "no last entry for a non-empty chain"},
		{"last seq off by one", odd, func(_ *HeadState, l **LastEntry) { (*l).Seq-- }, "last entry seq"},
		{"wrong head at even size", even, func(s *HeadState, l **LastEntry) { s.HeadHash = append([]byte{}, hs[4][:]...) }, "head hash differs from last entry"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, l := tt.h.State(), last(tt.h)
			tt.mutate(&s, &l)
			_, err := RestoreHead(s, l)
			if !errors.Is(err, ErrHeadState) || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("err = %v, want ErrHeadState with reason %q", err, tt.reason)
			}
		})
	}
}

func mustTime(t *testing.T, at string) time.Time {
	t.Helper()
	v, err := time.Parse(AtLayout, at)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
