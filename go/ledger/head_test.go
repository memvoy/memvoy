package ledger

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestHeadStateRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 7, 8, 50} {
		h, _, _, _ := appendN(t, n)
		r, err := RestoreHead(h.State())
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
	r, err := RestoreHead(part.State())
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

func TestRestoreHeadRejects(t *testing.T) {
	good, _, _, _ := appendN(t, 5) // 5 = 0b101: two range hashes, last one is the last leaf
	tests := []struct {
		name   string
		mutate func(*HeadState)
	}{
		{"bad tenant", func(s *HeadState) { s.Tenant = "acme" }},
		{"short head hash", func(s *HeadState) { s.HeadHash = s.HeadHash[:31] }},
		{"range too long", func(s *HeadState) { s.CompactRange = append(s.CompactRange, make([]byte, 32)) }},
		{"range too short", func(s *HeadState) { s.CompactRange = s.CompactRange[:1] }},
		{"short range hash", func(s *HeadState) { s.CompactRange[0] = s.CompactRange[0][:16] }},
		{"odd size, head is not last leaf", func(s *HeadState) { s.HeadHash[0] ^= 1 }},
		{"size above 2^53-1", func(s *HeadState) { s.NextSeq = MaxSafeInteger + 1 }},
		{"empty chain with head", func(s *HeadState) { s.NextSeq, s.CompactRange = 0, nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := good.State()
			tt.mutate(&s)
			if _, err := RestoreHead(s); !errors.Is(err, ErrHeadState) {
				t.Fatalf("err = %v, want ErrHeadState", err)
			}
		})
	}
	if _, err := RestoreHead(NewHead(tenant).State()); err != nil {
		t.Fatalf("empty head rejected: %v", err)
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
