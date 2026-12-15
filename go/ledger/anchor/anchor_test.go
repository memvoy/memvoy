package anchor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/memvoy/memvoy/go/internal/testledger"
	"github.com/memvoy/memvoy/go/ledger"
)

const (
	install = "01JF2Q0H8ZK4M1T2W3X4Y5Z6A7"
	tenant  = testledger.Tenant
	pfx     = install + "/" + tenant + "/"
)

func TestNames(t *testing.T) {
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	tests := []struct{ got, want string }{
		{must(CheckpointName(install, tenant, 0)), pfx + "checkpoints/00000000000000000000.note"},
		{must(CheckpointName(install, tenant, 1234568)), pfx + "checkpoints/00000000000001234568.note"},
		{must(CheckpointName(install, tenant, math.MaxUint64)), pfx + "checkpoints/18446744073709551615.note"},
		{must(RangeName(install, tenant, 1234568)), pfx + "checkpoints/00000000000001234568.range"},
		{must(SegmentName(install, tenant, 1200000, 1234567)), pfx + "segments/00000000000001200000-00000000000001234567.jsonl.zst"},
		{must(SegmentName(install, tenant, 7, 7)), pfx + "segments/00000000000000000007-00000000000000000007.jsonl.zst"},
		{must(KeyName(install, tenant, "memvoy-ledger-202612")), pfx + "keys/memvoy-ledger-202612.pub"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("got %s, want %s", tt.got, tt.want)
		}
		o, err := ParseName(tt.want)
		if err != nil {
			t.Errorf("ParseName(%s): %v", tt.want, err)
			continue
		}
		if again, _ := o.Name(); again != tt.want || o.Install != install || o.Tenant != tenant {
			t.Errorf("round trip %s: %+v", tt.want, o)
		}
	}
	o, _ := ParseName(tests[4].want)
	if o.Kind != KindSegment || o.First != 1200000 || o.Last != 1234567 {
		t.Fatalf("segment parsed as %+v", o)
	}
}

func TestNamesRejectBadParts(t *testing.T) {
	bad := []struct {
		name string
		f    func() (string, error)
	}{
		{"lowercase install", func() (string, error) { return CheckpointName(strings.ToLower(install), tenant, 1) }},
		{"install overflow", func() (string, error) { return CheckpointName("8"+install[1:], tenant, 1) }},
		{"uppercase tenant", func() (string, error) { return RangeName(install, strings.ToUpper(tenant), 1) }},
		{"tenant with slash", func() (string, error) { return RangeName(install, "../"+tenant[3:], 1) }},
		{"segment first after last", func() (string, error) { return SegmentName(install, tenant, 8, 7) }},
		{"key name with slash", func() (string, error) { return KeyName(install, tenant, "../k") }},
		{"key name with backslash", func() (string, error) { return KeyName(install, tenant, `a\b`) }},
		{"key name with plus", func() (string, error) { return KeyName(install, tenant, "a+b") }},
		{"key name with space", func() (string, error) { return KeyName(install, tenant, "a b") }},
		{"empty key name", func() (string, error) { return KeyName(install, tenant, "") }},
		{"long key name", func() (string, error) { return KeyName(install, tenant, strings.Repeat("k", 129)) }},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if s, err := tt.f(); !errors.Is(err, ErrName) || s != "" {
				t.Fatalf("got %q, %v", s, err)
			}
		})
	}
}

func TestParseNameRejects(t *testing.T) {
	tests := []string{
		pfx + "checkpoints/1234568.note",                                                   // short padding
		pfx + "checkpoints/000000000000001234568.note",                                     // 21 digits
		pfx + "checkpoints/99999999999999999999.note",                                      // above uint64
		pfx + "checkpoints/+0000000000001234568.note",                                      // sign
		pfx + "checkpoints/00000000000001234568.NOTE",                                      // case
		pfx + "checkpoints/00000000000001234568.pub",                                       // wrong suffix for dir
		pfx + "segments/00000000000000000008-00000000000000000007.jsonl.zst",               // first > last
		pfx + "segments/00000000000000000007.jsonl.zst",                                    // one bound
		pfx + "segments/00000000000000000001-00000000000000000002-3.jsonl.zst",             // extra part
		pfx + "keys/a+b.pub",                                                               // key name rule
		pfx + "keys/.pub",                                                                  // empty key name
		pfx + "x/checkpoints/00000000000001234568.note",                                    // extra segment
		"/" + pfx + "checkpoints/00000000000001234568.note",                                // leading slash
		install + "/" + strings.ToUpper(tenant) + "/checkpoints/00000000000000000001.note", // uppercase tenant
		pfx + "ledger/2026/12/12.jsonl.zst",                                                // archive, not anchor
		"",
	}
	for _, name := range tests {
		if o, err := ParseName(name); !errors.Is(err, ErrName) {
			t.Errorf("ParseName(%q) = %+v, %v", name, o, err)
		}
	}
	if _, err := (Object{Kind: "other", Install: install, Tenant: tenant}).Name(); !errors.Is(err, ErrName) {
		t.Fatal("rendered an unknown kind")
	}
}

func TestNameOrderIsNumeric(t *testing.T) {
	sizes := []uint64{0, 9, 10, 99, 100, 1234567, 1 << 40, math.MaxUint64}
	names := make([]string, len(sizes))
	for i, n := range sizes {
		names[i], _ = CheckpointName(install, tenant, n)
	}
	if !slices.IsSorted(names) {
		t.Fatalf("listing order is not numeric order: %v", names)
	}
}

func lines(t *testing.T, l *testledger.Ledger) []ledger.ExportLine {
	t.Helper()
	var out []ledger.ExportLine
	for _, raw := range bytes.SplitAfter(l.Export, []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		el, err := ledger.UnmarshalExportLine(bytes.TrimSuffix(raw, []byte("\n")))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, el)
	}
	return out
}

func encode(t *testing.T, ls []ledger.ExportLine) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewSegmentWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		if err := w.Write(l); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readAll(seg []byte, first, last uint64) ([]ledger.ExportLine, error) {
	r, err := NewSegmentReader(bytes.NewReader(seg), first, last)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []ledger.ExportLine
	for {
		l, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, l)
	}
}

func zstdOf(t *testing.T, b []byte) []byte {
	t.Helper()
	z, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	return z.EncodeAll(b, nil)
}

func TestSegmentRoundTrip(t *testing.T) {
	l, err := testledger.Generate(40, nil, map[int]bool{5: true}) // includes a redacted line
	if err != nil {
		t.Fatal(err)
	}
	all := lines(t, l)
	part := all[10:30]
	seg := encode(t, part)
	got, err := readAll(seg, 10, 29)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(part) {
		t.Fatalf("read %d lines, wrote %d", len(got), len(part))
	}
	// The decompressed segment is exactly the export lines for those seqs.
	plain, err := zstd.NewReader(bytes.NewReader(seg))
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	raw, err := io.ReadAll(plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := l.Export[l.LineStarts[10]:l.LineStarts[30]]; !bytes.Equal(raw, want) {
		t.Fatal("segment is not the canonical export lines")
	}
	// The redacted line survives too.
	if seg := encode(t, all[0:10]); true {
		got, err := readAll(seg, 0, 9)
		if err != nil || got[5].Payload != nil || got[5].RedactedBy == "" {
			t.Fatalf("redacted line: %v", err)
		}
	}
	var buf bytes.Buffer
	w, _ := NewSegmentWriter(&buf)
	if _, _, ok := w.Range(); ok {
		t.Fatal("empty writer reports a range")
	}
	for _, x := range part {
		_ = w.Write(x) // checked by encode above
	}
	first, last, ok := w.Range()
	if !ok || first != 10 || last != 29 {
		t.Fatalf("Range = %d, %d, %v", first, last, ok)
	}
	if err := w.Write(all[31]); !errors.Is(err, ErrSegmentRange) {
		t.Fatalf("writer accepted a seq gap: %v", err)
	}
	if err := w.Write(all[29]); !errors.Is(err, ErrSegmentRange) {
		t.Fatalf("writer accepted a repeated seq: %v", err)
	}
}

func TestSegmentRejects(t *testing.T) {
	l, err := testledger.Generate(12, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	all := lines(t, l)
	seg := encode(t, all[2:8])
	plain := l.Export[l.LineStarts[2]:l.LineStarts[8]]
	tests := []struct {
		name        string
		seg         []byte
		first, last uint64
		want        error
	}{
		{"truncated zstd", seg[:len(seg)-5], 2, 7, ErrSegment},
		{"not zstd", plain, 2, 7, ErrSegment},
		{"last line without newline", zstdOf(t, plain[:len(plain)-1]), 2, 7, ErrSegment},
		{"blank line", zstdOf(t, append(append([]byte{}, plain...), '\n')), 2, 7, ErrSegmentRange},
		{"non-canonical line", zstdOf(t, bytes.Replace(plain, []byte(`{"entry":`), []byte(`{ "entry":`), 1)), 2, 7, ErrSegment},
		{"crlf", zstdOf(t, bytes.ReplaceAll(plain, []byte("\n"), []byte("\r\n"))), 2, 7, ErrSegment},
		{"missing entry", zstdOf(t, append(append([]byte{}, l.Export[l.LineStarts[2]:l.LineStarts[4]]...), l.Export[l.LineStarts[5]:l.LineStarts[8]]...)), 2, 7, ErrSegmentRange},
		{"ends before last", seg, 2, 8, ErrSegmentRange},
		{"entries after last", seg, 2, 6, ErrSegmentRange},
		{"starts after first", seg, 1, 7, ErrSegmentRange},
		{"empty stream", zstdOf(t, nil), 2, 7, ErrSegmentRange},
		{"line too long", zstdOf(t, bytes.Repeat([]byte("x"), MaxLineBytes+1)), 2, 7, ErrSegment},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := readAll(tt.seg, tt.first, tt.last); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
	if _, err := NewSegmentReader(bytes.NewReader(seg), 7, 2); !errors.Is(err, ErrSegmentRange) {
		t.Fatal("reader accepted first > last")
	}
	// After a failure, Next keeps failing instead of resyncing.
	r, err := NewSegmentReader(bytes.NewReader(zstdOf(t, bytes.Replace(plain, []byte(`{"entry":`), []byte(`{ "entry":`), 1))), 2, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, err1 := r.Next()
	_, err2 := r.Next()
	if err1 == nil || !errors.Is(err2, ErrSegment) {
		t.Fatalf("errors after failure: %v, %v", err1, err2)
	}
}

func TestRangeVectors(t *testing.T) {
	var v struct {
		Leaves []string
		Trees  []struct {
			Size         uint64
			Root         string
			CompactRange []string `json:"compact_range"`
		}
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "vectors", "merkle", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	for _, tree := range v.Trees {
		var cr ledger.CompactRange
		for _, h := range v.Leaves[:tree.Size] {
			cr.Append(hash(t, h))
		}
		want := `{"hashes":[`
		for i, h := range tree.CompactRange {
			if i > 0 {
				want += ","
			}
			want += `"` + h + `"`
		}
		want += fmt.Sprintf(`],"tree_size":%d}`, tree.Size)
		if got := MarshalRange(cr); string(got) != want {
			t.Fatalf("size %d: got %s, want %s", tree.Size, got, want)
		}
		canon, err := ledger.Canonicalize([]byte(want))
		if err != nil || string(canon) != want {
			t.Fatalf("size %d: sidecar is not JCS", tree.Size)
		}
		got, err := ParseRange([]byte(want), ledger.Checkpoint{Size: tree.Size, Root: hash(t, tree.Root)})
		if err != nil || got.Root() != hash(t, tree.Root) || got.Size() != tree.Size {
			t.Fatalf("size %d: ParseRange: %v", tree.Size, err)
		}
	}
}

func hash(t *testing.T, s string) ledger.Hash {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hash %q", s)
	}
	return ledger.Hash(b)
}

// TestRangeRejectsForgedSidecar: the sidecar is unsigned, so everything in
// it must be tied to the signed checkpoint.
func TestRangeRejectsForgedSidecar(t *testing.T) {
	var cr, other ledger.CompactRange
	for i := range 13 { // 13 = 0b1101: three subtrees
		cr.Append(ledger.Hash{byte(i), 1})
		other.Append(ledger.Hash{byte(i), 2})
	}
	cp := ledger.Checkpoint{Size: 13, Root: cr.Root()}
	good := string(MarshalRange(cr))
	h := cr.Hashes()
	hx := func(x ledger.Hash) string { return hex.EncodeToString(x[:]) }
	tests := []struct{ name, sidecar string }{
		{"other log same size", string(MarshalRange(other))},
		{"hash changed", strings.Replace(good, hx(h[1]), hx(ledger.Hash{9}), 1)},
		{"hashes reordered", fmt.Sprintf(`{"hashes":["%s","%s","%s"],"tree_size":13}`, hx(h[1]), hx(h[0]), hx(h[2]))},
		{"extra hash", fmt.Sprintf(`{"hashes":["%s","%s","%s","%s"],"tree_size":13}`, hx(h[0]), hx(h[1]), hx(h[2]), hx(h[2]))},
		{"hash dropped", fmt.Sprintf(`{"hashes":["%s","%s"],"tree_size":13}`, hx(h[0]), hx(h[1]))},
		{"size differs from checkpoint", fmt.Sprintf(`{"hashes":["%s","%s","%s"],"tree_size":14}`, hx(h[0]), hx(h[1]), hx(h[2]))},
		{"uppercase hex", strings.Replace(good, hx(h[0]), strings.ToUpper(hx(h[0])), 1)},
		{"short hash", strings.Replace(good, hx(h[0]), hx(h[0])[:62], 1)},
		{"whitespace", strings.Replace(good, `,"tree_size"`, `, "tree_size"`, 1)},
		{"trailing newline", good + "\n"},
		{"keys reordered", strings.Replace(`{"tree_size":13,"hashes":X}`, "X", good[len(`{"hashes":`):strings.Index(good, `,"tree_size"`)], 1)},
		{"duplicate key", strings.Replace(good, `{`, `{"tree_size":13,`, 1)},
		{"extra key", strings.Replace(good, `}`, `,"x":1}`, 1)},
		{"miscased key", strings.Replace(good, `"tree_size"`, `"Tree_size"`, 1)},
		{"exponent size", strings.Replace(good, `:13}`, `:1.3e1}`, 1)},
		{"null hashes", `{"hashes":null,"tree_size":13}`},
		{"missing size", good[:strings.Index(good, `,"tree_size"`)] + "}"},
		{"array", "[" + good + "]"},
		{"empty", ""},
	}
	if _, err := ParseRange([]byte(good), cp); err != nil {
		t.Fatalf("good sidecar rejected: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseRange([]byte(tt.sidecar), cp); !errors.Is(err, ErrRange) {
				t.Fatalf("accepted %s: %v", tt.sidecar, err)
			}
		})
	}
	if _, err := ParseRange([]byte(`{"hashes":[],"tree_size":0}`), ledger.Checkpoint{Root: ledger.EmptyRoot}); err != nil {
		t.Fatalf("empty tree: %v", err)
	}
}

func TestKeyFile(t *testing.T) {
	var v struct {
		Key struct {
			Name        string
			PublicHex   string `json:"public_hex"`
			VerifierKey string `json:"verifier_key"`
		}
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "vectors", "note", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	pubRaw, _ := hex.DecodeString(v.Key.PublicHex)
	pub := ed25519.PublicKey(pubRaw)
	got, err := MarshalKey(v.Key.Name, pub)
	if err != nil || string(got) != v.Key.VerifierKey+"\n" {
		t.Fatalf("MarshalKey = %q, %v", got, err)
	}
	back, err := ParseKey(got, v.Key.Name)
	if err != nil || !pub.Equal(back) {
		t.Fatalf("ParseKey: %v", err)
	}
	vk := v.Key.VerifierKey
	parts := strings.Split(vk, "+")
	tests := []struct{ name, file, keyName string }{
		{"no newline", vk, v.Key.Name},
		{"two newlines", vk + "\n\n", v.Key.Name},
		{"crlf", vk + "\r\n", v.Key.Name},
		{"leading space", " " + vk + "\n", v.Key.Name},
		{"other file name", vk + "\n", "memvoy-ledger-202701"},
		{"wrong key id", parts[0] + "+00000000+" + parts[2] + "\n", v.Key.Name},
		{"raw public key", parts[0] + "+" + parts[1] + "+" + "Hq85eqY5QPwPrtx/AJqixbaOy5HJwb3SmWbfSduSfoM=\n", v.Key.Name},
		{"extra padding", vk + "=\n", v.Key.Name},
		{"private key", "PRIVATE+KEY+" + vk + "\n", v.Key.Name},
		{"empty", "", v.Key.Name},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseKey([]byte(tt.file), tt.keyName); !errors.Is(err, ErrKeyFile) {
				t.Fatalf("accepted %q: %v", tt.file, err)
			}
		})
	}
	if _, err := MarshalKey("a/b", pub); !errors.Is(err, ErrKeyFile) {
		t.Fatal("MarshalKey accepted a key name with '/'")
	}
	if _, err := MarshalKey("k", pub[:31]); !errors.Is(err, ErrKeyFile) {
		t.Fatal("MarshalKey accepted a short key")
	}
}

func TestParseSegmentFile(t *testing.T) {
	first, last, err := ParseSegmentFile("00000000000001200000-00000000000001234567.jsonl.zst")
	if err != nil || first != 1200000 || last != 1234567 {
		t.Fatalf("got %d, %d, %v", first, last, err)
	}
	for _, bad := range []string{
		"00000000000000000008-00000000000000000007.jsonl.zst",
		"00000000000000000001-00000000000000000002.jsonl",
		"1-2.jsonl.zst",
		"00000000000000000001.jsonl.zst",
		"latest.jsonl.zst",
		"segments/00000000000000000001-00000000000000000002.jsonl.zst",
	} {
		if _, _, err := ParseSegmentFile(bad); !errors.Is(err, ErrName) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A public key whose base64 contains '+' (the field separator) round-trips.
func TestParseKeyPlusInBase64(t *testing.T) {
	const name = "memvoy-ledger-plus"
	for i := 0; i < 1000; i++ {
		h := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		seed := h[:]
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		b, err := MarshalKey(name, pub)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(b), "+") < 3 {
			continue
		}
		back, err := ParseKey(b, name)
		if err != nil || !pub.Equal(back) {
			t.Fatalf("ParseKey: %v", err)
		}
		return
	}
	t.Fatal("no key with '+' in its base64")
}

func TestArchiveName(t *testing.T) {
	day := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	want := pfx + "ledger/2026/12/12.jsonl.zst"
	for _, d := range []time.Time{day, day.Add(23*time.Hour + 59*time.Minute), day.In(time.FixedZone("PST", -8*3600))} {
		if got, err := ArchiveName(install, tenant, d); err != nil || got != want {
			t.Fatalf("ArchiveName(%v) = %q, %v", d, got, err)
		}
	}
	o, err := ParseArchiveName(want)
	if err != nil || o.Kind != KindArchive || !o.Day.Equal(day) || o.Day.Location() != time.UTC || o.Install != install || o.Tenant != tenant {
		t.Fatalf("parsed %+v, %v", o, err)
	}
	if again, err := o.Name(); err != nil || again != want {
		t.Fatalf("round trip %q, %v", again, err)
	}
	if _, err := ParseName(want); !errors.Is(err, ErrName) {
		t.Fatal("ParseName took an archive name")
	}
	for _, f := range []func() (string, error){
		func() (string, error) { return ArchiveName(strings.ToLower(install), tenant, day) },
		func() (string, error) {
			return ArchiveName(install, tenant, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))
		},
		func() (string, error) { return ArchiveName(install, tenant, time.Time{}.Add(-time.Hour)) },
	} {
		if s, err := f(); !errors.Is(err, ErrName) || s != "" {
			t.Errorf("got %q, %v", s, err)
		}
	}
	for _, name := range []string{
		pfx + "ledger/2026/12/1.jsonl.zst",    // short day
		pfx + "ledger/2026/2/12.jsonl.zst",    // short month
		pfx + "ledger/2026/02/30.jsonl.zst",   // no such day
		pfx + "ledger/2026/12/12.jsonl",       // suffix
		pfx + "ledger/2026/12/12/x.jsonl.zst", // extra part
		pfx + "archive/2026/12/12.jsonl.zst",  // dir
		pfx + "ledger/+026/12/12.jsonl.zst",   // sign
		pfx + "segments/00000000000000000007-00000000000000000007.jsonl.zst",
		install + "/" + strings.ToUpper(tenant) + "/ledger/2026/12/12.jsonl.zst",
		"",
	} {
		if o, err := ParseArchiveName(name); !errors.Is(err, ErrName) {
			t.Errorf("ParseArchiveName(%q) = %+v, %v", name, o, err)
		}
	}
}
