package verify_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/memvoy/memvoy/go/internal/testledger"
	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/anchor"
	"github.com/memvoy/memvoy/go/ledger/verify"
	"golang.org/x/mod/sumdb/note"
)

// must is for test setup only: a setup error is a broken test.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func key(t *testing.T, name string, seed byte) testledger.Key {
	t.Helper()
	return must(testledger.NewKey(name, seed))
}

func vs(t *testing.T, keys ...testledger.Key) note.Verifiers {
	t.Helper()
	return must(testledger.Verifiers(keys...))
}

func runSrc(t *testing.T, src verify.Source, opts verify.Options) (verify.Result, *verify.Failure) {
	t.Helper()
	res, err := verify.Run(context.Background(), src, opts)
	var f *verify.Failure
	if err != nil && !errors.As(err, &f) {
		t.Fatalf("unexpected error: %v", err)
	}
	if f != nil && strings.Contains(f.Error(), testledger.Canary) {
		t.Fatalf("failure leaks payload content: %v", f)
	}
	return res, f
}

func wantFail(t *testing.T, f *verify.Failure, code verify.Code, seq uint64) {
	t.Helper()
	if f == nil || f.Code != code || f.Seq != seq {
		t.Fatalf("got %+v, want %s at %d", f, code, seq)
	}
}

var t0 = time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)

// ---- start from an anchored checkpoint + .range ----

type startFixture struct {
	b                *testledger.Builder
	k                testledger.Key
	cp20, cp40, rg20 []byte
}

func startLedger(t *testing.T) startFixture {
	t.Helper()
	k := key(t, "memvoy-ledger-a", 1)
	b := testledger.NewBuilder()
	ok(t, b.Fill(20))
	cp20, rg20 := must(b.Sign(k, t0)), anchor.MarshalRange(b.Range())
	ok(t, b.Fill(20))
	return startFixture{b: b, k: k, cp20: cp20, cp40: must(b.Sign(k, t0)), rg20: rg20}
}

func (s startFixture) opts(t *testing.T) verify.Options {
	return verify.Options{Trusted: vs(t, s.k), Origin: testledger.Origin, Checkpoints: [][]byte{s.cp40},
		From: &verify.Start{Checkpoint: s.cp20, Range: s.rg20}}
}

func segment(t *testing.T, b *testledger.Builder, first, last int) verify.Segment {
	t.Helper()
	var buf bytes.Buffer
	w := must(anchor.NewSegmentWriter(&buf))
	raw := b.Lines(first, last+1)
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		ok(t, w.Write(must(ledger.UnmarshalExportLine(bytes.TrimSuffix(line, []byte("\n"))))))
	}
	ok(t, w.Close())
	data := buf.Bytes()
	return verify.Segment{First: uint64(first), Last: uint64(last), Open: func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}}
}

func TestStartFromCheckpoint(t *testing.T) {
	s := startLedger(t)
	// From an export: entries before the start are skipped.
	res, f := run(t, s.b.Export(), s.opts(t))
	if f != nil || res.Start != 20 || res.Entries != 40 || res.SignedThrough != 40 || res.Checkpoints != 2 || res.Status() != verify.StatusVerified {
		t.Fatalf("export: res %+v, f %v", res, f)
	}
	// From an export holding only the entries after the start.
	res, f = run(t, s.b.Lines(20, 40), s.opts(t))
	if f != nil || res.Entries != 40 {
		t.Fatalf("tail export: res %+v, f %v", res, f)
	}
	// From anchored segments.
	segs := []verify.Segment{segment(t, s.b, 20, 29), segment(t, s.b, 30, 39)}
	res, f = runSrc(t, verify.Segments(segs), s.opts(t))
	if f != nil || res.Entries != 40 || res.SignedThrough != 40 {
		t.Fatalf("segments: res %+v, f %v", res, f)
	}
	// Nothing new since the start checkpoint.
	o := s.opts(t)
	o.Checkpoints = nil
	res, f = runSrc(t, verify.Segments(nil), o)
	if f != nil || res.Entries != 20 || res.SignedThrough != 20 || res.Status() != verify.StatusVerified {
		t.Fatalf("empty: res %+v, f %v", res, f)
	}
	// Checkpoints before the start are skipped, even if signed by a key
	// outside the trust given (an older, rotated key).
	o = s.opts(t)
	early := testledger.NewBuilder()
	ok(t, early.Fill(5))
	o.Checkpoints = append(o.Checkpoints, must(early.Sign(key(t, "memvoy-ledger-old", 7), t0)))
	if res, f := run(t, s.b.Export(), o); f != nil || res.Checkpoints != 2 {
		t.Fatalf("early checkpoint: res %+v, f %v", res, f)
	}
	// The start checkpoint listed again is matched but not counted twice.
	o = s.opts(t)
	o.Checkpoints = append(o.Checkpoints, s.cp20)
	if res, f := run(t, s.b.Export(), o); f != nil || res.Checkpoints != 2 {
		t.Fatalf("start listed twice: res %+v, f %v", res, f)
	}
}

func TestStartTampering(t *testing.T) {
	s := startLedger(t)
	other := testledger.NewBuilder()
	ok(t, other.Fill(19))
	ok(t, other.Add("gap", `{"kind":"gap","x":1}`))
	forkB := testledger.NewBuilder()
	ok(t, forkB.Fill(20))
	ok(t, forkB.Add("gap", `{"kind":"gap","fork":1}`))
	ok(t, forkB.Fill(19))
	forkedCP20 := must(other.Sign(s.k, t0))
	export := s.b.Export()
	tests := []struct {
		name string
		src  verify.Source
		mod  func(*verify.Options)
		code verify.Code
		seq  uint64
	}{
		{"forged range", verify.ExportSource(bytes.NewReader(export)), func(o *verify.Options) { o.From.Range = anchor.MarshalRange(other.Range()) }, verify.CodeRangeInvalid, 20},
		{"range of another size", verify.ExportSource(bytes.NewReader(export)), func(o *verify.Options) { o.From.Range = anchor.MarshalRange(s.b.Range()) }, verify.CodeRangeInvalid, 20},
		{"range not canonical", verify.ExportSource(bytes.NewReader(export)), func(o *verify.Options) { o.From.Range = append(s.rg20, '\n') }, verify.CodeRangeInvalid, 20},
		{"untrusted start", verify.ExportSource(bytes.NewReader(export)), func(o *verify.Options) { o.Trusted = vs(t, key(t, "memvoy-ledger-a", 9)) }, verify.CodeCheckpointInvalid, 20},
		{"another history at the start size", verify.ExportSource(bytes.NewReader(export)), func(o *verify.Options) { o.Checkpoints = append(o.Checkpoints, forkedCP20) }, verify.CodeCheckpointMismatch, 20},
		{"entries after the start forked", verify.ExportSource(bytes.NewReader(forkB.Export())), nil, verify.CodeCheckpointMismatch, 40},
		{"payload after the start changed", verify.ExportSource(bytes.NewReader(changePayload(t, export, 24))), nil, verify.CodePayloadChanged, 24},
		{"segments start late", verify.Segments([]verify.Segment{segment(t, s.b, 21, 39)}), nil, verify.CodeMissingEntry, 20},
		{"segments gap", verify.Segments([]verify.Segment{segment(t, s.b, 20, 29), segment(t, s.b, 31, 39)}), nil, verify.CodeMissingEntry, 30},
		{"segments overlap", verify.Segments([]verify.Segment{segment(t, s.b, 20, 29), segment(t, s.b, 29, 39)}), nil, verify.CodeMissingEntry, 30},
		{"segment named wrong", verify.Segments([]verify.Segment{func() verify.Segment { g := segment(t, s.b, 20, 39); g.Last = 40; return g }()}), nil, verify.CodeMissingEntry, 40},
		{"segment corrupt", verify.Segments([]verify.Segment{{First: 20, Last: 39, Open: func(context.Context) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("not zstd")), nil
		}}}), nil, verify.CodeUnreadableLine, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := s.opts(t)
			from := *o.From
			o.From = &from
			if tt.mod != nil {
				tt.mod(&o)
			}
			_, f := runSrc(t, tt.src, o)
			wantFail(t, f, tt.code, tt.seq)
		})
	}
	o := s.opts(t)
	o.Trusted = nil
	if _, err := verify.Export(context.Background(), bytes.NewReader(export), o); !errors.Is(err, verify.ErrConfig) {
		t.Fatalf("From without trusted keys: %v", err)
	}
	errOpen := errors.New("bucket unavailable")
	_, err := verify.Run(context.Background(), verify.Segments([]verify.Segment{{First: 20, Last: 39, Open: func(context.Context) (io.ReadCloser, error) { return nil, errOpen }}}), s.opts(t))
	if !errors.Is(err, errOpen) {
		t.Fatalf("open error: %v", err)
	}
}

// ---- key rotation (§7.9) ----

func rotateDoc(oldName string, n testledger.Key) string {
	return fmt.Sprintf(`{"kind":"ledger.key_rotate","new_key_name":%q,"new_public_key":%q,"old_key_name":%q}`, n.Name, n.VerifierKey, oldName)
}

type rotFixture struct {
	a, b, c          testledger.Key
	export           []byte
	cp10, cp15, cp20 []byte
	cp15ByB, cp20ByA []byte
	cp15ByC          []byte
}

func rotLedger(t *testing.T) rotFixture {
	t.Helper()
	f := rotFixture{a: key(t, "memvoy-ledger-a", 1), b: key(t, "memvoy-ledger-b", 2), c: key(t, "memvoy-ledger-c", 3)}
	l := testledger.NewBuilder()
	ok(t, l.Fill(10))
	f.cp10 = must(l.Sign(f.a, t0))
	ok(t, l.Add("ledger.key_rotate", rotateDoc(f.a.Name, f.b))) // seq 10
	ok(t, l.Fill(4))
	f.cp15, f.cp15ByB, f.cp15ByC = must(l.Sign(f.a, t0)), must(l.Sign(f.b, t0)), must(l.Sign(f.c, t0))
	ok(t, l.Fill(5))
	f.cp20, f.cp20ByA = must(l.Sign(f.b, t0)), must(l.Sign(f.a, t0))
	f.export = l.Export()
	return f
}

func TestKeyRotation(t *testing.T) {
	r := rotLedger(t)
	o := verify.Options{Trusted: vs(t, r.a), Origin: testledger.Origin, Checkpoints: [][]byte{r.cp10, r.cp15, r.cp20}}
	res, f := run(t, r.export, o)
	if f != nil || res.SignedThrough != 20 || len(res.Rotations) != 1 || res.Status() != verify.StatusVerified {
		t.Fatalf("res %+v, f %v", res, f)
	}
	if got := res.Rotations[0]; got != (verify.Rotation{Seq: 10, OldKey: r.a.Name, NewKey: r.b.Name, SignedAt: 15}) {
		t.Fatalf("rotation %+v", got)
	}
	// Rotation in the unsigned tail: reported, trust not moved.
	o.Checkpoints = [][]byte{r.cp10}
	res, f = run(t, r.export, o)
	if f != nil || res.Rotations[0].SignedAt != 0 || res.Status() != verify.StatusUnsignedTail {
		t.Fatalf("tail: res %+v, f %v", res, f)
	}
	tests := []struct {
		name    string
		trusted note.Verifiers
		cps     [][]byte
		code    verify.Code
		seq     uint64
	}{
		{"covering checkpoint signed only by the new key", vs(t, r.a), [][]byte{r.cp10, r.cp15ByB, r.cp20}, verify.CodeCheckpointInvalid, 15},
		{"covering checkpoint signed by another trusted key", vs(t, r.a, r.c), [][]byte{r.cp10, r.cp15ByC, r.cp20}, verify.CodeKeyRotationUnsigned, 15},
		{"old key after the rotation", vs(t, r.a), [][]byte{r.cp10, r.cp15, r.cp20ByA}, verify.CodeCheckpointInvalid, 20},
		{"new key trusted from the start is not enough", vs(t, r.b), [][]byte{r.cp10, r.cp15, r.cp20}, verify.CodeCheckpointInvalid, 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, f := run(t, r.export, verify.Options{Trusted: tt.trusted, Origin: testledger.Origin, Checkpoints: tt.cps})
			wantFail(t, f, tt.code, tt.seq)
		})
	}
}

func TestKeyRotationEntries(t *testing.T) {
	a, b, c := key(t, "memvoy-ledger-a", 1), key(t, "memvoy-ledger-b", 2), key(t, "memvoy-ledger-c", 3)
	build := func(t *testing.T, docs ...string) []byte {
		l := testledger.NewBuilder()
		ok(t, l.Fill(3))
		for _, d := range docs {
			ok(t, l.Add("ledger.key_rotate", d))
		}
		return l.Export()
	}
	good := rotateDoc(a.Name, b)
	tests := []struct {
		name string
		docs []string
		code verify.Code
		seq  uint64
	}{
		{"name differs from the key", []string{rotateDoc(a.Name, testledger.Key{Name: "memvoy-ledger-x", VerifierKey: b.VerifierKey})}, verify.CodeKeyRotationInvalid, 3},
		{"same old and new", []string{rotateDoc(b.Name, b)}, verify.CodeKeyRotationInvalid, 3},
		{"bad verifier key id", []string{strings.Replace(good, strings.Split(b.VerifierKey, "+")[1], "00000000", 1)}, verify.CodeKeyRotationInvalid, 3},
		{"miscased key", []string{strings.Replace(good, `"old_key_name"`, `"Old_key_name"`, 1)}, verify.CodeKeyRotationInvalid, 3},
		{"extra key", []string{strings.Replace(good, `{"kind"`, `{"comment":"x","kind"`, 1)}, verify.CodeKeyRotationInvalid, 3},
		{"missing key", []string{fmt.Sprintf(`{"kind":"ledger.key_rotate","new_key_name":%q,"new_public_key":%q}`, b.Name, b.VerifierKey)}, verify.CodeKeyRotationInvalid, 3},
		{"second rotation before the first is signed", []string{good, rotateDoc(b.Name, c)}, verify.CodeKeyRotationInvalid, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, f := run(t, build(t, tt.docs...), verify.Options{})
			wantFail(t, f, tt.code, tt.seq)
		})
	}
	// A duplicate key cannot be stored canonically: caught before any key is read.
	l := testledger.NewBuilder()
	ok(t, l.Fill(3))
	ok(t, l.AddRaw("ledger.key_rotate", []byte(strings.Replace(good, `{"kind"`, `{"kind":"ledger.key_rotate","kind"`, 1))))
	_, f := run(t, l.Export(), verify.Options{})
	wantFail(t, f, verify.CodePayloadNotCanonical, 3)
	// A rotation that does not replace the current key, after a signed one.
	l = testledger.NewBuilder()
	ok(t, l.Add("ledger.key_rotate", good))
	cp1 := must(l.Sign(a, t0))
	ok(t, l.Add("ledger.key_rotate", rotateDoc(a.Name, c)))
	_, f = run(t, l.Export(), verify.Options{Trusted: vs(t, a), Origin: testledger.Origin, Checkpoints: [][]byte{cp1}})
	wantFail(t, f, verify.CodeKeyRotationInvalid, 1)
	// A redacted rotation can never move trust.
	l = testledger.NewBuilder()
	ok(t, l.Fill(2))
	ok(t, l.Add("ledger.key_rotate", good))
	_, f = run(t, redactLine(t, l.Export(), 2), verify.Options{})
	wantFail(t, f, verify.CodeKeyRotationInvalid, 2)
}

// changePayload swaps the payload of the entry at seq for another valid one.
func changePayload(t *testing.T, export []byte, seq int) []byte {
	t.Helper()
	ls := bytes.SplitAfter(export, []byte("\n"))
	l := must(ledger.UnmarshalExportLine(bytes.TrimSuffix(ls[seq], []byte("\n"))))
	l.Payload = &ledger.Payload{Salt: l.Payload.Salt, Bytes: []byte(`{"kind":"gap","changed":1}`)}
	ls[seq] = append(must(ledger.MarshalExportLine(l)), '\n')
	return bytes.Join(ls, nil)
}

// redactLine removes the payload of the entry at seq, as a redaction does.
func redactLine(t *testing.T, export []byte, seq int) []byte {
	t.Helper()
	ls := bytes.SplitAfter(export, []byte("\n"))
	l := must(ledger.UnmarshalExportLine(bytes.TrimSuffix(ls[seq], []byte("\n"))))
	l.Payload, l.RedactedBy = nil, testledger.RedactCommand
	ls[seq] = append(must(ledger.MarshalExportLine(l)), '\n')
	return bytes.Join(ls, nil)
}

// ---- restore (§7.11) ----

func restoreDoc(next uint64, head ledger.Hash, anchored, reissued uint64) string {
	return fmt.Sprintf(`{"anchored_tree_size":%d,"backup_time":"2026-12-12T03:00:00Z","db_head_before":{"head_hash":%q,"next_seq":%d},"kind":"ledger.restore","operator":"01JF2Y7A1B2C3D4E5F6G7H8J9K","reason_code":"incident","reissued_from_seq":%d}`,
		anchored, head, next, reissued)
}

type restoreFixture struct {
	k                          testledger.Key
	export                     []byte
	cp20, lost30, cp36, late30 []byte
	sameSecond30               []byte
	plainFork                  []byte
}

// restoreLedger: 30 entries, anchored at 20, an unanchored checkpoint at 30;
// the database is restored to its backup at 25 entries, records the restore
// at seq 25 and grows to 36 entries, signed and anchored at 36.
func restoreLedger(t *testing.T) restoreFixture {
	t.Helper()
	f := restoreFixture{k: key(t, "memvoy-ledger-a", 1)}
	base := testledger.NewBuilder()
	ok(t, base.Fill(20))
	f.cp20 = must(base.Sign(f.k, t0))
	ok(t, base.Fill(5))
	old := base.Clone()
	ok(t, old.Fill(5))
	f.lost30 = must(old.Sign(f.k, t0.Add(time.Hour)))
	f.late30 = must(old.Sign(f.k, t0.Add(30*time.Hour))) // signed after the restore
	plain := base.Clone()
	ok(t, plain.Add("gap", `{"kind":"gap","plain":1}`))
	ok(t, plain.Fill(10))
	f.plainFork = plain.Export()
	restored := base.Clone()
	// The restore entry is written half a second into its second; a lost
	// checkpoint stamped with that same second may be later than it.
	restored.SetClock(t0.Add(24*time.Hour + 500*time.Millisecond))
	f.sameSecond30 = must(old.Sign(f.k, t0.Add(24*time.Hour+900*time.Millisecond)))
	ok(t, restored.Add("ledger.restore", restoreDoc(25, base.Hash(), 20, 25)))
	ok(t, restored.Fill(10))
	f.cp36 = must(restored.Sign(f.k, t0.Add(25*time.Hour)))
	f.export = restored.Export()
	return f
}

func (r restoreFixture) opts(t *testing.T, unanchored ...[]byte) verify.Options {
	return verify.Options{Trusted: vs(t, r.k), Origin: testledger.Origin, Checkpoints: [][]byte{r.cp20, r.cp36}, Unanchored: unanchored}
}

func TestAcknowledgedRestore(t *testing.T) {
	r := restoreLedger(t)
	res, f := run(t, r.export, r.opts(t, r.lost30))
	if f != nil || res.SignedThrough != 36 || res.Checkpoints != 2 {
		t.Fatalf("res %+v, f %v", res, f)
	}
	if res.Status() != verify.StatusAcknowledgedRestore || len(res.Restores) != 1 {
		t.Fatalf("status %s, restores %+v", res.Status(), res.Restores)
	}
	if got := res.Restores[0]; got != (verify.Restore{Seq: 25, ReissuedFrom: 25, LostCheckpoints: 1, LostEntries: 5}) {
		t.Fatalf("restore %+v", got)
	}
	// No lost checkpoint supplied: still an acknowledged restore, never "verified".
	res, f = run(t, r.export, r.opts(t))
	if f != nil || res.Status() != verify.StatusAcknowledgedRestore || res.Restores[0].LostCheckpoints != 0 {
		t.Fatalf("res %+v, f %v", res, f)
	}
	// Unanchored checkpoints of the current history must still match.
	if res, f := run(t, r.export, r.opts(t, r.cp36)); f != nil || res.Restores[0].LostCheckpoints != 0 {
		t.Fatalf("matching unanchored: res %+v, f %v", res, f)
	}
	// DB head behind the anchors: entries 15..19 came back from segments, so
	// the restore is at the anchored size and the head hash is not checkable.
	k := r.k
	b := testledger.NewBuilder()
	ok(t, b.Fill(20))
	cp20 := must(b.Sign(k, t0))
	ok(t, b.Add("ledger.restore", restoreDoc(15, ledger.Hash{1}, 20, 20)))
	if res, f := run(t, b.Export(), verify.Options{Trusted: vs(t, k), Origin: testledger.Origin, Checkpoints: [][]byte{cp20}}); f != nil || res.Restores[0].ReissuedFrom != 20 {
		t.Fatalf("behind anchors: res %+v, f %v", res, f)
	}
}

func TestRestoreTampering(t *testing.T) {
	r := restoreLedger(t)
	tests := []struct {
		name   string
		export []byte
		opts   verify.Options
		code   verify.Code
		seq    uint64
	}{
		{"lost checkpoint given as anchored", r.export, func() verify.Options {
			o := r.opts(t)
			o.Checkpoints = append(o.Checkpoints, r.lost30)
			return o
		}(), verify.CodeCheckpointMismatch, 30},
		{"lost checkpoint signed after the restore", r.export, r.opts(t, r.late30), verify.CodeCheckpointMismatch, 30},
		{"lost checkpoint signed in the restore's second, after it", r.export, r.opts(t, r.sameSecond30), verify.CodeCheckpointMismatch, 30},
		{"divergence without a restore entry", r.plainFork, verify.Options{Trusted: vs(t, r.k), Origin: testledger.Origin, Checkpoints: [][]byte{r.cp20}, Unanchored: [][]byte{r.lost30}}, verify.CodeCheckpointMismatch, 30},
		{"divergent anchored checkpoint before the restore point", r.export, func() verify.Options {
			o := r.opts(t)
			o.Unanchored = [][]byte{forkedAt(t, r.k, 20)}
			return o
		}(), verify.CodeCheckpointMismatch, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, f := run(t, tt.export, tt.opts)
			wantFail(t, f, tt.code, tt.seq)
		})
	}
	base := testledger.NewBuilder()
	ok(t, base.Fill(25))
	h := base.Hash()
	good := restoreDoc(25, h, 20, 25)
	entries := []struct{ name, doc string }{
		{"not at reissued_from_seq", restoreDoc(24, h, 20, 24)},
		{"reissued is not max(next, anchored)", restoreDoc(25, h, 26, 25)},
		{"wrong head hash", restoreDoc(25, ledger.Hash{7}, 20, 25)},
		{"miscased key", strings.Replace(good, `"operator"`, `"Operator"`, 1)},
		{"extra key", strings.Replace(good, `"kind"`, `"reason":"disk failure","kind"`, 1)},
		{"operator email", strings.Replace(good, `01JF2Y7A1B2C3D4E5F6G7H8J9K`, `ops@example.com`, 1)},
	}
	for _, e := range entries {
		t.Run(e.name, func(t *testing.T) {
			b := base.Clone()
			ok(t, b.Add("ledger.restore", e.doc))
			_, f := run(t, b.Export(), verify.Options{})
			wantFail(t, f, verify.CodeRestoreInvalid, 25)
		})
	}
	b := base.Clone()
	ok(t, b.Add("ledger.restore", good))
	_, f := run(t, redactLine(t, b.Export(), 25), verify.Options{})
	wantFail(t, f, verify.CodeRestoreInvalid, 25)
	b = base.Clone()
	ok(t, b.AddRaw("ledger.restore", []byte(strings.Replace(good, `"kind"`, `"kind":"ledger.restore","kind"`, 1))))
	_, f = run(t, b.Export(), verify.Options{})
	wantFail(t, f, verify.CodePayloadNotCanonical, 25)
}

// forkedAt signs a checkpoint at size n of a different history.
func forkedAt(t *testing.T, k testledger.Key, n int) []byte {
	t.Helper()
	b := testledger.NewBuilder()
	ok(t, b.Fill(n-1))
	ok(t, b.Add("gap", `{"kind":"gap","fork":1}`))
	return must(b.Sign(k, t0))
}
