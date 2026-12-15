package ledger

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

const tenant = "6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b"

var t0 = time.Date(2026, 12, 12, 15, 2, 14, 131250000, time.UTC)

func TestCanonicalize(t *testing.T) {
	tests := []struct {
		name, doc string
		want      error
	}{
		{"duplicate key", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"nested duplicate", `{"x":[{"k":1,"k":1}]}`, ErrDuplicateKey},
		{"integer above 2^53-1", `{"n":9007199254740992}`, ErrNumberRange},
		{"integer below -(2^53-1)", `[-9007199254740992]`, ErrNumberRange},
		{"float above 2^53-1", `[9007199254740992.0]`, ErrNumberRange},
		{"exponent above 2^53-1", `[1e20]`, ErrNumberRange},
		{"overflow", `[1e400]`, ErrNumberRange},
		{"huge integer literal", `[123456789012345678901234567890]`, ErrNumberRange},
		{"trailing data", `{} {}`, ErrTrailingData},
		{"truncated", `{"a":`, ErrInvalidJSON},
		{"lone surrogate", `["\ud800"]`, ErrInvalidJSON},
		{"invalid utf-8", "[\"\xff\"]", ErrInvalidJSON},
		{"top-level string", `"x"`, ErrTopLevel},
		{"top-level number", `1`, ErrTopLevel},
		{"top-level null", `null`, ErrTopLevel},
		{"top-level true", ` true`, ErrTopLevel},
		{"empty document", ``, ErrTopLevel},
		{"rounds into range", `[9007199254740991.4]`, nil},
		{"rounds out of range", `[9007199254740991.6]`, ErrNumberRange},
		{"max safe integer", `[9007199254740991,-9007199254740991]`, nil},
		{"in-range exponent", `[1e15,1E-7]`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Canonicalize([]byte(tt.doc))
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if err == nil && !IsCanonical(out) {
				t.Fatal("output does not canonicalize to itself")
			}
		})
	}
}

func TestIsCanonical(t *testing.T) {
	tests := []struct {
		name, doc string
		want      bool
	}{
		{"canonical object", `{"a":1,"b":[true,null]}`, true},
		{"exponent not normalized", `[1E-7]`, false},
		{"whitespace", `{"a": 1}`, false},
		{"unsorted keys", `{"b":1,"a":2}`, false},
		{"duplicate keys", `{"a":1,"a":1}`, false},
		{"out-of-range number in canonical spelling", `[100000000000000000000]`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsCanonical([]byte(tt.doc)); got != tt.want {
				t.Fatalf("IsCanonical = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestErrorsNeverEchoValues(t *testing.T) {
	const canary = "CANARY-ledger-7f3a"
	docs := []string{`{"` + canary + `":1,"` + canary + `":2}`, `{"x":"` + canary + `"`, `[1` + canary + `]`}
	for _, doc := range docs {
		_, err := Canonicalize([]byte(doc))
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Errorf("error %v leaks the input or is missing", err)
		}
	}
	e := validEntry()
	e.Kind = canary
	if _, err := e.Hash(); err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("entry error %v leaks the input or is missing", err)
	}
	if _, err := ParseCheckpoint(canary + "\n"); err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("checkpoint error %v leaks the input or is missing", err)
	}
}

func TestDomainSeparation(t *testing.T) {
	// The same 64 bytes hashed as a leaf, an interior node and a payload must differ.
	var a, b Hash
	copy(a[:], bytes.Repeat([]byte{1}, 32))
	copy(b[:], bytes.Repeat([]byte{2}, 32))
	data := append(append([]byte{}, a[:]...), b[:]...)
	leaf, node, payload := LeafHash(data), NodeHash(a, b), PayloadHash(a[:], b[:])
	if leaf == node || leaf == payload || node == payload {
		t.Fatal("hash domains collide")
	}
}

func validEntry() Entry {
	return Entry{Alg: AlgSHA256, At: FormatAt(t0), Kind: "memory.write", Refs: []string{},
		SchemaVersion: 1, Seq: 0, Tenant: tenant, V: 1}
}

func TestEntryValidate(t *testing.T) {
	ok := validEntry()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.At != "2026-12-12T15:02:14.131250Z" {
		t.Fatalf("FormatAt = %s", ok.At)
	}
	tests := []struct {
		name   string
		mutate func(*Entry)
	}{
		{"v2", func(e *Entry) { e.V = 2 }},
		{"alg", func(e *Entry) { e.Alg = "sha512" }},
		{"millis", func(e *Entry) { e.At = "2026-12-12T15:02:14.131Z" }},
		{"offset", func(e *Entry) { e.At = "2026-12-12T15:02:14.131250+01:00" }},
		{"impossible date", func(e *Entry) { e.At = "2026-02-30T15:02:14.131250Z" }},
		{"kind case", func(e *Entry) { e.Kind = "Memory.Write" }},
		{"kind trailing dot", func(e *Entry) { e.Kind = "gap." }},
		{"tenant", func(e *Entry) { e.Tenant = "acme" }},
		{"null refs", func(e *Entry) { e.Refs = nil }},
		{"unsorted refs", func(e *Entry) { e.Refs = []string{"01JF3Q8M2N4P6R8T0V2X4Z6B8D", "01JF2ZK0A1B2C3D4E5F6G7H8J9"} }},
		{"duplicate refs", func(e *Entry) { e.Refs = []string{"01JF2ZK0A1B2C3D4E5F6G7H8J9", "01JF2ZK0A1B2C3D4E5F6G7H8J9"} }},
		{"non-ULID ref", func(e *Entry) { e.Refs = []string{"jane@example.com"} }},
		{"seq above 2^53-1", func(e *Entry) { e.Seq = MaxSafeInteger + 1 }},
		{"schema version 0", func(e *Entry) { e.SchemaVersion = 0 }},
		{"seq 0 with nonzero prev", func(e *Entry) { e.PrevHash[0] = 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := validEntry()
			tt.mutate(&e)
			if err := e.Validate(); err == nil {
				t.Fatal("accepted")
			}
			if _, err := e.Hash(); err == nil {
				t.Fatal("hashed")
			}
		})
	}
	gap := validEntry()
	gap.Kind = "gap"
	if err := gap.Validate(); err != nil {
		t.Fatalf("single-segment kind rejected: %v", err)
	}
}

func TestEntryCanonicalForm(t *testing.T) {
	e := validEntry()
	c, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"alg":"sha256","at":"2026-12-12T15:02:14.131250Z","kind":"memory.write","payload_hash":"` +
		strings.Repeat("0", 64) + `","prev_hash":"` + strings.Repeat("0", 64) +
		`","refs":[],"schema_version":1,"seq":0,"tenant":"` + tenant + `","v":1}`
	if string(c) != want {
		t.Fatalf("got  %s\nwant %s", c, want)
	}
}

// countingReader yields deterministic salts (T5).
type countingReader struct{ n byte }

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n++
		p[i] = r.n
	}
	return len(p), nil
}

func appendN(t *testing.T, n int) (*Head, []Entry, []Hash, []Payload) {
	t.Helper()
	h := NewHead(tenant)
	salts := &countingReader{}
	var es []Entry
	var hs []Hash
	var ps []Payload
	for i := 0; i < n; i++ {
		p, err := NewPayload([]byte(fmt.Sprintf(`{"i":%d,"kind":"tool.action"}`, i)), salts)
		if err != nil {
			t.Fatal(err)
		}
		e, eh, err := h.Append("tool.action", t0.Add(time.Duration(i)*time.Microsecond),
			[]string{"01JF3Q8M2N4P6R8T0V2X4Z6B8D", "01JF2ZK0A1B2C3D4E5F6G7H8J9", "01JF3Q8M2N4P6R8T0V2X4Z6B8D"}, 1, p)
		if err != nil {
			t.Fatal(err)
		}
		es, hs, ps = append(es, e), append(hs, eh), append(ps, p)
	}
	return h, es, hs, ps
}

func TestNewPayloadUsesCryptoRandByDefault(t *testing.T) {
	a, err := NewPayload([]byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPayload([]byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Salt) != SaltSize || bytes.Equal(a.Salt, b.Salt) {
		t.Fatal("salt is not fresh 32 random bytes")
	}
}

func TestChainAppendAndLink(t *testing.T) {
	h, es, hs, ps := appendN(t, 50)
	if h.NextSeq != 50 || h.Hash != hs[49] || h.Range.Root() != MerkleRoot(hs) {
		t.Fatal("head out of sync")
	}
	if len(es[3].Refs) != 2 || es[3].Refs[0] != "01JF2ZK0A1B2C3D4E5F6G7H8J9" {
		t.Fatalf("refs not sorted and de-duplicated: %v", es[3].Refs)
	}
	prev := ZeroHash
	for i := range es {
		if err := Link(prev, uint64(i), &es[i], hs[i]); err != nil {
			t.Fatalf("seq %d: %v", i, err)
		}
		if err := ps[i].Check(es[i].PayloadHash); err != nil {
			t.Fatal(err)
		}
		prev = hs[i]
	}
}

func TestChainDetectsTampering(t *testing.T) {
	_, es, hs, ps := appendN(t, 5)
	changedKind := es[3]
	changedKind.Kind = "memory.read"
	changedPayload := ps[2]
	changedPayload.Bytes = bytes.Replace(changedPayload.Bytes, []byte(`"i":2`), []byte(`"i":9`), 1)
	changedSalt := Payload{Salt: append([]byte{}, ps[2].Salt...), Bytes: ps[2].Bytes}
	changedSalt.Salt[0] ^= 1
	nonCanonical := Payload{Salt: ps[0].Salt, Bytes: []byte(`{"kind":"tool.action", "i":0}`)}

	tests := []struct {
		name string
		err  error
		want error
	}{
		{"changed kind", Link(hs[2], 3, &changedKind, hs[3]), ErrEntryChanged},
		{"wrong prev", Link(hs[1], 3, &es[3], hs[3]), ErrChainBroken},
		{"seq gap", Link(hs[2], 4, &es[3], hs[3]), ErrMissingEntry},
		{"changed payload", changedPayload.Check(es[2].PayloadHash), ErrPayloadChanged},
		{"changed salt", changedSalt.Check(es[2].PayloadHash), ErrPayloadChanged},
		{"non-canonical payload", nonCanonical.Check(nonCanonical.Hash()), ErrNotCanonical},
		{"redacted payload", Payload{}.Check(es[1].PayloadHash), ErrPayloadRedacted},
		{"missing salt", Payload{Bytes: ps[1].Bytes}.Check(es[1].PayloadHash), ErrSaltInvalid},
		{"short salt", Payload{Salt: ps[1].Salt[:16], Bytes: ps[1].Bytes}.Check(es[1].PayloadHash), ErrSaltInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !errors.Is(tt.err, tt.want) {
				t.Fatalf("err = %v, want %v", tt.err, tt.want)
			}
		})
	}
}

// naiveRoot is RFC 6962 §2.1 written out directly, as an independent check.
func naiveRoot(l []Hash) Hash {
	switch len(l) {
	case 0:
		return EmptyRoot
	case 1:
		return l[0]
	}
	k := 1
	for k*2 < len(l) {
		k *= 2
	}
	return NodeHash(naiveRoot(l[:k]), naiveRoot(l[k:]))
}

func TestCompactRange(t *testing.T) {
	var leaves []Hash
	var c CompactRange
	for i := 0; i <= 300; i++ {
		if c.Root() != naiveRoot(leaves) {
			t.Fatalf("size %d: root mismatch", i)
		}
		if len(c.Hashes()) > 64 {
			t.Fatal("range too large")
		}
		l := LeafHash([]byte{byte(i), byte(i >> 8)})
		leaves = append(leaves, l)
		c.Append(l)
	}
	if _, err := NewCompactRange(5, c.Hashes()[:1]); err == nil {
		t.Fatal("accepted mismatched range")
	}
}

func testKey(t *testing.T, b byte) (note.Signer, note.Verifier) {
	t.Helper()
	seed := bytes.Repeat([]byte{b}, 32) // test-only key
	s, err := NewSigner("memvoy-ledger-test", seed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier("memvoy-ledger-test", ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

func TestCheckpointRoundTrip(t *testing.T) {
	h, _, _, _ := appendN(t, 7)
	origin := "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/" + tenant
	cp := Checkpoint{Origin: origin, Size: h.NextSeq,
		Root: h.Range.Root(), Chain: h.Hash, Time: t0}
	s, v := testKey(t, 1)
	msg, err := SignCheckpoint(cp, s)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := OpenCheckpoint(msg, note.VerifierList(v), origin)
	if err != nil {
		t.Fatal(err)
	}
	if got.Size != 7 || got.Root != cp.Root || got.Chain != cp.Chain || !got.Time.Equal(t0.Truncate(time.Second)) {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	_, other := testKey(t, 2)
	if _, _, err := OpenCheckpoint(msg, note.VerifierList(other), origin); err == nil {
		t.Fatal("opened with an untrusted key")
	}
	tampered := bytes.Replace(msg, []byte("\n7\n"), []byte("\n8\n"), 1)
	if _, _, err := OpenCheckpoint(tampered, note.VerifierList(v), origin); err == nil {
		t.Fatal("opened a tampered checkpoint")
	}
	// Correctly signed by a trusted key, but for another log.
	otherLog := cp
	otherLog.Origin = "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/0b8e2c4d-5f6a-4b7c-8d9e-0f1a2b3c4d5e"
	msg2, err := SignCheckpoint(otherLog, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenCheckpoint(msg2, note.VerifierList(v), origin); !errors.Is(err, ErrCheckpointOrigin) {
		t.Fatalf("other origin: err = %v, want ErrCheckpointOrigin", err)
	}
	if _, err := NewSigner("memvoy-ledger-test", []byte("short")); err == nil {
		t.Fatal("accepted a short seed")
	}
}

func TestParseCheckpointRejects(t *testing.T) {
	good, err := Checkpoint{Origin: "o", Size: 1, Time: t0}.Body()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCheckpoint(good); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, body string }{
		{"no final newline", strings.TrimSuffix(good, "\n")},
		{"leading zero size", strings.Replace(good, "\n1\n", "\n01\n", 1)},
		{"extra line", good + "extra 1\n"},
		{"short root", strings.Replace(good, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "AAAA", 1)},
		{"bad chain", strings.Replace(good, "chain 0", "chain X", 1)},
		{"bad time", strings.Replace(good, "time 2026", "time 26", 1)},
		{"empty origin", "\n" + strings.SplitN(good, "\n", 2)[1]},
		{"origin with trailing space", strings.Replace(good, "o\n", "o \n", 1)},
		{"plus sign in size", strings.Replace(good, "\n1\n", "\n+1\n", 1)},
		{"time with fraction", strings.Replace(good, "Z\n", ".5Z\n", 1)},
		{"uppercase chain hex", strings.Replace(good, "chain "+strings.Repeat("0", 64), "chain "+strings.Repeat("0", 63)+"A", 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseCheckpoint(tt.body); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := (Checkpoint{Origin: "a\nb"}).Body(); err == nil {
		t.Error("origin with newline accepted")
	}
}

func FuzzParseCheckpoint(f *testing.F) {
	good, err := Checkpoint{Origin: "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/" + tenant, Size: 42, Time: t0}.Body()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add("o\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nchain " + strings.Repeat("0", 64) + "\ntime 2026-12-12T15:02:14Z\n")
	f.Fuzz(func(t *testing.T, body string) {
		c, err := ParseCheckpoint(body)
		if err != nil {
			return
		}
		again, err := c.Body()
		if err != nil || again != body {
			t.Fatalf("accepted a body that does not round-trip: %q", body)
		}
	})
}
