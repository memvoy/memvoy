package verify_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"github.com/memvoy/memvoy/go/internal/testledger"
	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/verify"
	"golang.org/x/mod/sumdb/note"
)

func gen(t *testing.T, n int, cps []int, redact map[int]bool) *testledger.Ledger {
	t.Helper()
	l, err := testledger.Generate(n, cps, redact)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func trusted(t *testing.T, l *testledger.Ledger) note.Verifiers {
	t.Helper()
	v, err := note.NewVerifier(l.VerifierKey)
	if err != nil {
		t.Fatal(err)
	}
	return note.VerifierList(v)
}

func cpOpts(t *testing.T, l *testledger.Ledger) verify.Options {
	t.Helper()
	return verify.Options{Checkpoints: l.Checkpoints, Trusted: trusted(t, l), Origin: testledger.Origin}
}

func run(t *testing.T, export []byte, opts verify.Options) (verify.Result, *verify.Failure) {
	t.Helper()
	res, err := verify.Export(context.Background(), bytes.NewReader(export), opts)
	var f *verify.Failure
	if err != nil && !errors.As(err, &f) {
		t.Fatalf("unexpected error: %v", err)
	}
	return res, f
}

var (
	big     *testledger.Ledger
	bigOnce sync.Once
	bigErr  error
)

// ledger10k is shared by the 10k-entry tests (generating it is the slow part under -race).
func ledger10k(t *testing.T) *testledger.Ledger {
	t.Helper()
	bigOnce.Do(func() { big, bigErr = testledger.Generate(10000, []int{1, 4096, 10000}, nil) })
	if bigErr != nil {
		t.Fatal(bigErr)
	}
	return big
}

// Acceptance (#4): a generated 10k-entry export verifies.
func TestExport10kVerifies(t *testing.T) {
	l := ledger10k(t)
	res, f := run(t, l.Export, cpOpts(t, l))
	if f != nil {
		t.Fatalf("FAIL %v", f)
	}
	if res.Entries != 10000 || res.Checkpoints != 3 || len(res.Redactions) != 0 {
		t.Fatalf("result %+v", res)
	}
}

func flip(b []byte, off int, mask byte) []byte {
	c := append([]byte{}, b...)
	c[off] ^= mask
	return c
}

func checkFlip(t *testing.T, l *testledger.Ledger, opts verify.Options, off int, mask byte) {
	t.Helper()
	_, f := run(t, flip(l.Export, off, mask), opts)
	want := uint64(l.LineOf(off))
	if f == nil {
		t.Fatalf("byte %d ^ %#x (entry %d): not detected", off, mask, want)
	}
	if f.Seq != want {
		t.Fatalf("byte %d ^ %#x: named seq %d (%s), want entry %d", off, mask, f.Seq, f.Code, want)
	}
	if strings.Contains(f.Error(), testledger.Canary) {
		t.Fatalf("failure message leaks payload content: %s", f.Error())
	}
}

// Acceptance (#4): flipping any one byte names the entry it belongs to.
// Every byte of a small export (covering every kind of field), three bit masks.
func TestEveryByteFlipNamesItsEntry(t *testing.T) {
	l := gen(t, 6, []int{7}, map[int]bool{4: true}) // 6 entries + 1 ledger.redact, all signed
	opts := cpOpts(t, l)
	for _, mask := range []byte{0x01, 0x02, 0x20, 0x80} {
		for line := range l.LineStarts {
			t.Run(fmt.Sprintf("mask %#x line %d", mask, line), func(t *testing.T) {
				t.Parallel()
				end := len(l.Export)
				if line+1 < len(l.LineStarts) {
					end = l.LineStarts[line+1]
				}
				for off := l.LineStarts[line]; off < end; off++ {
					checkFlip(t, l, opts, off, mask)
				}
			})
		}
	}
}

// The same on the 10k export, with checkpoints, for a seeded sample of bytes.
func TestByteFlipsIn10kExport(t *testing.T) {
	l := ledger10k(t)
	opts := cpOpts(t, l)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 8; i++ {
		off, mask := rng.IntN(len(l.Export)), byte(1)<<rng.IntN(8)
		t.Run(fmt.Sprintf("byte %d mask %#x", off, mask), func(t *testing.T) {
			t.Parallel()
			checkFlip(t, l, opts, off, mask)
		})
	}
}

func lines(l *testledger.Ledger) [][]byte {
	return bytes.SplitAfter(l.Export, []byte("\n"))[:len(l.LineStarts)]
}

func TestStructuralTampering(t *testing.T) {
	l := gen(t, 20, []int{20}, nil)
	ls := lines(l)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	withCP := cpOpts(t, l)
	tests := []struct {
		name   string
		export []byte
		opts   verify.Options
		code   verify.Code
		seq    uint64
	}{
		{"deleted line", join(join(ls[:7]...), join(ls[8:]...)), verify.Options{}, verify.CodeMissingEntry, 7},
		{"swapped lines", join(join(ls[:3]...), ls[4], ls[3], join(ls[5:]...)), verify.Options{}, verify.CodeMissingEntry, 3},
		{"duplicated line", join(join(ls[:6]...), ls[5], join(ls[6:]...)), verify.Options{}, verify.CodeMissingEntry, 6},
		{"tail removed, checkpoint present", join(ls[:15]...), withCP, verify.CodeExportTruncated, 20},
		{"empty export", nil, verify.Options{}, verify.CodeEmptyExport, 0},
		{"blank line inside", join(join(ls[:2]...), []byte("\n"), join(ls[2:]...)), verify.Options{}, verify.CodeUnreadableLine, 2},
		{"line too long", join(ls[0], bytes.Repeat([]byte("x"), verify.MaxLineBytes+1)), verify.Options{}, verify.CodeUnreadableLine, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, f := run(t, tt.export, tt.opts)
			if f == nil || f.Code != tt.code || f.Seq != tt.seq {
				t.Fatalf("got %+v, want code %s seq %d", f, tt.code, tt.seq)
			}
		})
	}
	// Without a checkpoint, a removed tail cannot be detected: that is why the CLI says so.
	if _, f := run(t, join(ls[:15]...), verify.Options{}); f != nil {
		t.Fatalf("unexpected failure %v", f)
	}
}

func TestCheckpointProblems(t *testing.T) {
	l := gen(t, 10, []int{5, 10}, nil)
	ls := lines(l)
	other := "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/0b8e2c4d-5f6a-4b7c-8d9e-0f1a2b3c4d5e"
	tests := []struct {
		name   string
		export []byte
		opts   verify.Options
		code   verify.Code
		seq    uint64
	}{
		{"untrusted signer", l.Export, verify.Options{Checkpoints: l.Checkpoints, Trusted: untrusted(t), Origin: testledger.Origin}, verify.CodeCheckpointInvalid, 5},
		{"other origin", l.Export, verify.Options{Checkpoints: l.Checkpoints, Trusted: trusted(t, l), Origin: other}, verify.CodeCheckpointMismatch, 5},
		{"entries of another tenant", bytes.ReplaceAll(l.Export, []byte(testledger.Tenant), []byte("0b8e2c4d-5f6a-4b7c-8d9e-0f1a2b3c4d5e")), cpOpts(t, l), verify.CodeTenantMismatch, 0},
		{"self-consistent fork from entry 7", forkAt(t, ls, 7), cpOpts(t, l), verify.CodeCheckpointMismatch, 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, f := run(t, tt.export, tt.opts)
			if f == nil || f.Code != tt.code || f.Seq != tt.seq {
				t.Fatalf("got %+v, want code %s seq %d", f, tt.code, tt.seq)
			}
		})
	}
	noOrigin := verify.Options{Checkpoints: l.Checkpoints, Trusted: trusted(t, l)}
	if _, err := verify.Export(context.Background(), bytes.NewReader(l.Export), noOrigin); !errors.Is(err, verify.ErrConfig) {
		t.Fatalf("checkpoints without origin: err = %v", err)
	}
}

func untrusted(t *testing.T) note.Verifiers {
	t.Helper()
	_, vkey, err := note.GenerateKey(rand.NewChaCha8([32]byte{9}), testledger.KeyName)
	if err != nil {
		t.Fatal(err)
	}
	v, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return note.VerifierList(v)
}

// forkAt keeps entries before i and appends n-i different, self-consistent
// entries: every hash and link is valid, so only a signed checkpoint can tell.
func forkAt(t *testing.T, ls [][]byte, i int) []byte {
	t.Helper()
	fork, err := testledger.Fork(bytes.Join(ls[:i], nil), len(ls)-i)
	if err != nil {
		t.Fatal(err)
	}
	return fork
}

func TestRedactionsAreReportedNotFailures(t *testing.T) {
	l := gen(t, 30, []int{32}, map[int]bool{4: true, 17: true}) // + 2 ledger.redact entries
	res, f := run(t, l.Export, cpOpts(t, l))
	if f != nil {
		t.Fatalf("FAIL %v", f)
	}
	if len(res.Redactions) != 2 || res.Redactions[0].Seq != 4 || res.Redactions[1].Seq != 17 {
		t.Fatalf("redactions %+v", res.Redactions)
	}
	// A redaction must be recorded by a ledger.redact entry naming the same command.
	forged := bytes.Replace(l.Export, []byte(`"redacted_by":"`+testledger.RedactCommand), []byte(`"redacted_by":"01JF4B7Q2W8C1N3P5R7T9V0X3Z`), 1)
	if _, f := run(t, forged, cpOpts(t, l)); f == nil || f.Code != verify.CodeRedactionUnattested || f.Seq != 4 {
		t.Fatalf("got %+v, want redaction_unattested at 4", f)
	}
	// Half-redacted: salt removed but payload kept.
	ls := lines(l)
	bad := bytes.Replace(ls[5], []byte(`"salt":"`), []byte(`"salt":null,"x":"`), 1)
	if _, f := run(t, bytes.Join(append(append([][]byte{}, ls[:5]...), append([][]byte{bad}, ls[6:]...)...), nil), verify.Options{}); f == nil || f.Seq != 5 {
		t.Fatalf("got %+v, want failure at 5", f)
	}
}

func TestContextCancel(t *testing.T) {
	l := gen(t, 10, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := verify.Export(ctx, bytes.NewReader(l.Export), verify.Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestSignedThrough(t *testing.T) {
	l := gen(t, 200, []int{100}, nil)
	res, f := run(t, l.Export, cpOpts(t, l))
	if f != nil || res.SignedThrough != 100 || res.Entries != 200 {
		t.Fatalf("res %+v, f %v", res, f)
	}
	// A fork after the last checkpoint is internally consistent: it verifies,
	// but only the first 100 entries are proven.
	fork := forkAt(t, lines(l), 100)
	res, f = run(t, fork, cpOpts(t, l))
	if f != nil || res.SignedThrough != 100 || res.Entries != 200 {
		t.Fatalf("fork: res %+v, f %v", res, f)
	}
	if res, f := run(t, l.Export, verify.Options{}); f != nil || res.SignedThrough != 0 {
		t.Fatalf("no checkpoint: res %+v, f %v", res, f)
	}
}

func TestRedactionAttestationRules(t *testing.T) {
	// The ledger.redact entry is seq 30, beyond the checkpoint at 30: unsigned.
	tail := gen(t, 30, []int{30}, map[int]bool{4: true})
	if _, f := run(t, tail.Export, cpOpts(t, tail)); f == nil || f.Code != verify.CodeRedactionUnattested || f.Seq != 4 {
		t.Fatalf("attestation in unsigned tail: got %+v", f)
	}
	opts := cpOpts(t, tail)
	opts.AllowUnsignedTail = true
	if _, f := run(t, tail.Export, opts); f != nil {
		t.Fatalf("allowed unsigned tail: %v", f)
	}
	bad := []struct{ name, doc string }{
		{"miscased key", `{"kind":"ledger.redact","payload_hash_redacted":%q,"Command_id":%q}`},
		{"extra key", `{"kind":"ledger.redact","payload_hash_redacted":%q,"command_id":%q,"note":"x"}`},
		{"wrong kind", `{"kind":"gap","payload_hash_redacted":%q,"command_id":%q}`},
		{"missing kind", `{"payload_hash_redacted":%q,"command_id":%q}`},
	}
	for _, b := range bad {
		t.Run(b.name, func(t *testing.T) {
			doc := b.doc
			l, err := testledger.GenerateWith(testledger.Config{N: 10, Checkpoints: []int{11}, Redact: map[int]bool{3: true},
				RedactDoc: func(h ledger.Hash, cmd string) string { return fmt.Sprintf(doc, h, cmd) }})
			if err != nil {
				t.Fatal(err)
			}
			if _, f := run(t, l.Export, cpOpts(t, l)); f == nil || f.Code != verify.CodeRedactionUnattested || f.Seq != 3 {
				t.Fatalf("got %+v", f)
			}
		})
	}
	ok, err := testledger.GenerateWith(testledger.Config{N: 10, Checkpoints: []int{11}, Redact: map[int]bool{3: true},
		RedactDoc: func(h ledger.Hash, cmd string) string {
			return fmt.Sprintf(`{"kind":"ledger.redact","payload_hash_redacted":%q,"command_id":%q}`, h, cmd)
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, f := run(t, ok.Export, cpOpts(t, ok)); f != nil {
		t.Fatalf("well-formed attestation without reason_code rejected: %v", f)
	}
}

func TestRedactAttestation(t *testing.T) {
	const h = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const cmd = "01JF2Q0H8ZK4M1T2W3X4Y5Z6A7"
	for doc, want := range map[string]string{
		`{"kind":"ledger.redact","payload_hash_redacted":"` + h + `","command_id":"` + cmd + `"}`:                      h + " " + cmd,
		`{"kind":"ledger.redact","payload_hash_redacted":"` + h + `","command_id":"` + cmd + `","reason_code":"gdpr"}`: h + " " + cmd,
		`{"kind":"ledger.redact","payload_hash_redacted":"` + h + `","command_id":"` + cmd + `","reason_code":1}`:      "",
		`{"kind":"ledger.redact","payload_hash_redacted":"` + strings.ToUpper(h) + `","command_id":"` + cmd + `"}`:     "",
		`{"kind":"ledger.redact","payload_hash_redacted":"` + h + `","command_id":"81JF2Q0H8ZK4M1T2W3X4Y5Z6A7"}`:       "",
		`{"kind":"ledger.redact","payload_hash_redacted":"` + h + `"}`:                                                 "",
		`[]`: "",
	} {
		got, ok := verify.RedactAttestation([]byte(doc))
		if got != want || ok != (want != "") {
			t.Errorf("%s: got %q %v, want %q", doc, got, ok, want)
		}
	}
}

func TestOriginMustBeWellFormed(t *testing.T) {
	l := gen(t, 5, []int{5}, nil)
	for _, origin := range []string{"x/" + testledger.Tenant, "memvoy.local/01jf2q0h8zk4m1t2w3x4y5z6a7/" + testledger.Tenant, testledger.Origin + "/"} {
		o := cpOpts(t, l)
		o.Origin = origin
		if _, err := verify.Export(context.Background(), bytes.NewReader(l.Export), o); !errors.Is(err, verify.ErrConfig) {
			t.Fatalf("origin %q: err = %v", origin, err)
		}
	}
}
