package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/memvoy/memvoy/go/internal/testledger"
)

func write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(t *testing.T, stdin []byte, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, bytes.NewReader(stdin), &out, &errb)
	for _, s := range []string{out.String(), errb.String()} {
		if strings.Contains(s, testledger.Canary) {
			t.Fatalf("output leaks payload content: %q", s)
		}
	}
	return code, out.String(), errb.String()
}

func TestCLI(t *testing.T) {
	l, err := testledger.Generate(200, []int{100, 201}, map[int]bool{50: true}) // + 1 ledger.redact entry
	if err != nil {
		t.Fatal(err)
	}
	export := write(t, "export.jsonl", l.Export)
	cp1, cp2 := write(t, "100.note", l.Checkpoints[0]), write(t, "201.note", l.Checkpoints[1])
	onlyCP1 := []string{"--key", l.VerifierKey, "--origin", testledger.Origin, "--checkpoint", cp1}
	plain, err := testledger.Generate(150, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	withCP := []string{"--key", l.VerifierKey, "--origin", testledger.Origin, "--checkpoint", cp1, "--checkpoint", cp2}
	flipped := append([]byte{}, l.Export...)
	off := l.LineStarts[123] + 40
	flipped[off] ^= 0x01

	tests := []struct {
		name   string
		stdin  []byte
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"ok with checkpoints", nil, append(withCP, export), exitOK, "OK entries=201 signed_through=201 ", ""},
		{"ok reports redaction", nil, append(withCP, export), exitOK, "REDACTED entry seq=50 by " + testledger.RedactCommand, ""},
		{"redaction attested only in unsigned tail", nil, append(append([]string{}, onlyCP1...), export), exitFailed, "", "redaction_unattested"},
		{"no checkpoint at all", plain.Export, []string{"-"}, exitIncomplete, "UNSIGNED entries=0..149 not covered by any checkpoint\nNOTE no signed checkpoint: this proves only internal consistency; anyone could have produced this export", "unsigned_tail"},
		{"no checkpoint, tail allowed", plain.Export, []string{"--allow-unsigned-tail", "-"}, exitOK, "OK entries=150 signed_through=0", ""},
		{"flipped byte names entry", flipped, append(withCP, "-"), exitFailed, "FAIL entry seq=123 kind=", "entry_changed"},
		{"truncated tail with checkpoint", l.Export[:l.LineStarts[150]], append(withCP, "-"), exitFailed, "FAIL checkpoint tree_size=201: export ends at 150 entries", "export_truncated"},
		{"checkpoint without key", nil, []string{"--checkpoint", cp1, export}, exitUsage, "", "usage_error"},
		{"checkpoint without origin", nil, []string{"--key", l.VerifierKey, "--checkpoint", cp1, export}, exitUsage, "", "usage_error"},
		{"key without checkpoint", nil, []string{"--key", l.VerifierKey, "--origin", testledger.Origin, export}, exitUsage, "", "usage_error"},
		{"malformed origin", nil, []string{"--key", l.VerifierKey, "--origin", "memvoy.local/x/y", "--checkpoint", cp1, export}, exitUsage, "", "usage_error"},
		{"bad key string", nil, []string{"--key", "nope", "--origin", testledger.Origin, "--checkpoint", cp1, export}, exitUsage, "", "usage_error"},
		{"missing file", nil, []string{filepath.Join(t.TempDir(), "none.jsonl")}, exitUsage, "", "io_error"},
		{"no arguments", nil, nil, exitUsage, "", "usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errs := runCLI(t, tt.stdin, tt.args...)
			if code != tt.code || !strings.Contains(out, tt.stdout) || !strings.Contains(errs, tt.stderr) {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errs)
			}
		})
	}
}

func TestCLIForkAfterLastCheckpoint(t *testing.T) {
	l, err := testledger.Generate(200, []int{100}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fork, err := testledger.Fork(l.Export[:l.LineStarts[100]], 100)
	if err != nil {
		t.Fatal(err)
	}
	cp := write(t, "100.note", l.Checkpoints[0])
	code, out, errs := runCLI(t, fork, "--key", l.VerifierKey, "--origin", testledger.Origin, "--checkpoint", cp, "-")
	if code != exitIncomplete || !strings.Contains(out, "UNSIGNED entries=100..199 not covered by any checkpoint") ||
		strings.Contains(out, "OK ") || !strings.Contains(errs, "unsigned_tail") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errs)
	}
}

// An acknowledged restore is a separate verdict: never "OK", exit 0 only
// when every entry is signed.
func TestCLIAcknowledgedRestoreAndRotation(t *testing.T) {
	a, err := testledger.NewKey("memvoy-ledger-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := testledger.NewKey("memvoy-ledger-b", 2)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)
	l := testledger.NewBuilder()
	steps := []func() error{
		func() error { return l.Fill(10) },
		func() error {
			return l.Add("ledger.key_rotate", fmt.Sprintf(`{"kind":"ledger.key_rotate","new_key_name":%q,"new_public_key":%q,"old_key_name":%q}`, b.Name, b.VerifierKey, a.Name))
		},
		func() error { return l.Fill(4) },
	}
	for _, s := range steps {
		if err := s(); err != nil {
			t.Fatal(err)
		}
	}
	cp15, err := l.Sign(a, t0)
	if err != nil {
		t.Fatal(err)
	}
	head := l.Hash()
	l.SetClock(t0.Add(time.Hour))
	if err := l.Add("ledger.restore", fmt.Sprintf(`{"anchored_tree_size":15,"backup_time":"2026-12-12T03:00:00Z","db_head_before":{"head_hash":%q,"next_seq":15},"kind":"ledger.restore","operator":"01JF2Y7A1B2C3D4E5F6G7H8J9K","reason_code":"incident","reissued_from_seq":15}`, head)); err != nil {
		t.Fatal(err)
	}
	if err := l.Fill(4); err != nil {
		t.Fatal(err)
	}
	cp20, err := l.Sign(b, t0.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	export := write(t, "export.jsonl", l.Export())
	args := []string{"--key", a.VerifierKey, "--origin", testledger.Origin, "--checkpoint", write(t, "15.note", cp15)}

	code, out, errs := runCLI(t, nil, append(append(append([]string{}, args...), "--checkpoint", write(t, "20.note", cp20)), export)...)
	if code != exitOK || strings.Contains(out, "OK ") || !strings.Contains(out, "ACKNOWLEDGED_RESTORE entries=20 signed_through=20") ||
		!strings.Contains(out, "RESTORE acknowledged restore at seq=15: seqs from 15 were re-issued") ||
		!strings.Contains(out, "KEY_ROTATION entry seq=10 old=memvoy-ledger-a new=memvoy-ledger-b signed_at=15") ||
		strings.TrimSpace(errs) != "acknowledged_restore" {
		t.Fatalf("signed: code=%d stdout=%q stderr=%q", code, out, errs)
	}
	// The restore is in the unsigned tail: exit 3, still never OK.
	code, out, errs = runCLI(t, nil, append(append([]string{}, args...), export)...)
	if code != exitIncomplete || strings.Contains(out, "OK ") || !strings.Contains(out, "RESTORE acknowledged restore at seq=15") ||
		!strings.Contains(errs, "unsigned_tail") {
		t.Fatalf("unsigned: code=%d stdout=%q stderr=%q", code, out, errs)
	}
	code, out, _ = runCLI(t, nil, append(append(append([]string{}, args...), "--allow-unsigned-tail"), export)...)
	if code != exitOK || strings.Contains(out, "OK ") || !strings.Contains(out, "ACKNOWLEDGED_RESTORE entries=20 signed_through=15") {
		t.Fatalf("tail allowed: code=%d stdout=%q", code, out)
	}
}
