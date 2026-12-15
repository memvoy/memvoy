package ledger

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

func loadVectors(t *testing.T, group string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", group, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func mustHash(t *testing.T, s string) Hash {
	t.Helper()
	h, err := ParseHash(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestVectorsJCS(t *testing.T) {
	var v struct {
		Cases      []struct{ Name, Input, Canonical string }
		MustReject []struct {
			Name     string
			InputB64 string `json:"input_b64"`
		} `json:"must_reject"`
	}
	loadVectors(t, "jcs", &v)
	for _, c := range v.MustReject {
		raw, err := base64.StdEncoding.DecodeString(c.InputB64)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Canonicalize(raw); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
	for _, c := range v.Cases {
		got, err := Canonicalize([]byte(c.Input))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(got) != c.Canonical {
			t.Errorf("%s: got %s want %s", c.Name, got, c.Canonical)
		}
		if !IsCanonical(got) || (c.Input != c.Canonical && IsCanonical([]byte(c.Input))) {
			t.Errorf("%s: IsCanonical wrong", c.Name)
		}
	}
}

type entryVec struct {
	Entry     Entry
	EntryJCS  string `json:"entry_jcs"`
	EntryHash string `json:"entry_hash"`
	SaltB64   string `json:"salt_b64"`
	Payload   string `json:"payload_jcs"`
}

func TestVectorsStandaloneEntries(t *testing.T) {
	var v struct{ Standalone []entryVec }
	loadVectors(t, "entry", &v)
	if len(v.Standalone) == 0 {
		t.Fatal("no standalone entries")
	}
	for _, ev := range v.Standalone {
		salt, err := base64.StdEncoding.DecodeString(ev.SaltB64)
		if err != nil {
			t.Fatal(err)
		}
		if err := (Payload{Salt: salt, Bytes: []byte(ev.Payload)}).Check(ev.Entry.PayloadHash); err != nil {
			t.Errorf("seq %d: %v", ev.Entry.Seq, err)
		}
		h, err := ev.Entry.Hash()
		if err != nil || h.String() != ev.EntryHash {
			t.Errorf("seq %d: entry hash mismatch (%v)", ev.Entry.Seq, err)
		}
	}
}

func TestVectorsEntryChain(t *testing.T) {
	var v struct{ Entries []entryVec }
	loadVectors(t, "entry", &v)
	head := NewHead(v.Entries[0].Entry.Tenant)
	for _, ev := range v.Entries {
		salt, _ := base64.StdEncoding.DecodeString(ev.SaltB64)
		p := Payload{Salt: salt, Bytes: []byte(ev.Payload)}
		if err := p.Check(ev.Entry.PayloadHash); err != nil {
			t.Fatalf("seq %d: %v", ev.Entry.Seq, err)
		}
		c, err := ev.Entry.Canonical()
		if err != nil || string(c) != ev.EntryJCS {
			t.Fatalf("seq %d: canonical entry mismatch (%v)", ev.Entry.Seq, err)
		}
		if err := Link(head.Hash, head.NextSeq, &ev.Entry, mustHash(t, ev.EntryHash)); err != nil {
			t.Fatalf("seq %d: %v", ev.Entry.Seq, err)
		}
		// Rebuild the same entry through Append and expect identical bytes.
		at, _ := time.Parse(AtLayout, ev.Entry.At)
		e, h, err := head.Append(ev.Entry.Kind, at, ev.Entry.Refs, ev.Entry.SchemaVersion, p)
		if err != nil {
			t.Fatal(err)
		}
		if h.String() != ev.EntryHash || e.PrevHash != ev.Entry.PrevHash {
			t.Fatalf("seq %d: Append produced a different entry", ev.Entry.Seq)
		}
	}
}

func TestVectorsMerkle(t *testing.T) {
	var v struct {
		Leaves []string
		Trees  []struct {
			Size         uint64
			Root         string
			CompactRange []string `json:"compact_range"`
		}
	}
	loadVectors(t, "merkle", &v)
	var c CompactRange
	for _, tr := range v.Trees {
		for c.Size() < tr.Size {
			c.Append(mustHash(t, v.Leaves[c.Size()]))
		}
		if c.Root().String() != tr.Root {
			t.Errorf("size %d: root mismatch", tr.Size)
		}
		got := c.Hashes()
		if len(got) != len(tr.CompactRange) {
			t.Fatalf("size %d: range length %d want %d", tr.Size, len(got), len(tr.CompactRange))
		}
		for i := range got {
			if got[i].String() != tr.CompactRange[i] {
				t.Errorf("size %d: range[%d] mismatch", tr.Size, i)
			}
		}
		// A range restored from storage continues identically.
		r, err := NewCompactRange(tr.Size, got)
		if err != nil || r.Root() != c.Root() {
			t.Errorf("size %d: restore failed: %v", tr.Size, err)
		}
	}
}

const vectorOrigin = "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b"

func TestVectorsSignedNotes(t *testing.T) {
	var v struct {
		Key struct {
			Name      string
			SeedHex   string `json:"seed_hex"`
			PublicHex string `json:"public_hex"`
			KeyIDHex  string `json:"key_id_hex"`
		}
		Checkpoints []struct {
			TreeSize   uint64 `json:"tree_size"`
			Body, Note string
		}
		InvalidNotes []struct{ Why, Note string } `json:"invalid_notes"`
	}
	loadVectors(t, "note", &v)
	seed, _ := hex.DecodeString(v.Key.SeedHex)
	pub, _ := hex.DecodeString(v.Key.PublicHex)
	id := KeyID(v.Key.Name, pub)
	if hex.EncodeToString(id[:]) != v.Key.KeyIDHex {
		t.Fatal("key id mismatch")
	}
	signer, err := NewSigner(v.Key.Name, seed)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(v.Key.Name, pub)
	if err != nil {
		t.Fatal(err)
	}
	trusted := note.VerifierList(verifier)
	for _, cp := range v.Checkpoints {
		parsed, err := ParseCheckpoint(cp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Size != cp.TreeSize {
			t.Errorf("size %d parsed as %d", cp.TreeSize, parsed.Size)
		}
		signed, err := SignCheckpoint(parsed, signer)
		if err != nil {
			t.Fatal(err)
		}
		if string(signed) != cp.Note {
			t.Errorf("tree %d: re-signed note differs", cp.TreeSize)
		}
		if _, _, err := OpenCheckpoint([]byte(cp.Note), trusted, vectorOrigin); err != nil {
			t.Errorf("tree %d: %v", cp.TreeSize, err)
		}
	}
	for _, bad := range v.InvalidNotes {
		if _, _, err := OpenCheckpoint([]byte(bad.Note), trusted, vectorOrigin); err == nil {
			t.Errorf("accepted invalid note: %s", bad.Why)
		}
	}
}
