package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
