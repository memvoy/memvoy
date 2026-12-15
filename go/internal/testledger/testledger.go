// Package testledger generates deterministic ledger exports and signed
// checkpoints for tests. All keys are test-only.
package testledger

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/memvoy/memvoy/go/ledger"
	"golang.org/x/mod/sumdb/note"
)

// Tenant is the tenant id of generated ledgers.
const Tenant = "6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b"

// Canary appears inside every generated payload, so tests can assert that
// no output ever echoes payload content.
const Canary = "CANARY-verify-7f3a"

// Origin is the checkpoint origin line of generated ledgers.
const Origin = "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/" + Tenant

// KeyName is the checkpoint key name of the test signer.
const KeyName = "memvoy-ledger-test-only"

var kinds = []string{"producer.batch", "memory.write", "memory.read", "tool.action", "gap", "audit.view_content"}

// Ledger is a generated export with its signer.
type Ledger struct {
	Export      []byte   // canonical lines, one per entry, each ending in '\n'
	LineStarts  []int    // byte offset of each line
	Checkpoints [][]byte // signed notes at the requested sizes
	VerifierKey string   // trusted key for Checkpoints
}

// seededReader yields a deterministic byte stream for salts.
type seededReader struct{ state uint64 }

func (r *seededReader) Read(p []byte) (int, error) {
	for i := range p {
		r.state = r.state*6364136223846793005 + 1442695040888963407
		p[i] = byte(r.state >> 56)
	}
	return len(p), nil
}

// RedactCommand is the command ULID used for generated redactions.
const RedactCommand = "01JF4B7Q2W8C1N3P5R7T9V0X2Z"

// Generate builds n entries from seq 0 and signs a checkpoint at each size in
// checkpointSizes. For each seq in redact, the payload is removed from the
// export and a ledger.redact entry recording it is appended after entry n-1,
// so the export has n + len(redact) entries.
func Generate(n int, checkpointSizes []int, redact map[int]bool) (*Ledger, error) {
	return GenerateWith(Config{N: n, Checkpoints: checkpointSizes, Redact: redact})
}

// Config controls GenerateWith.
type Config struct {
	N           int
	Checkpoints []int        // tree sizes to sign (up to N + len(Redact))
	Redact      map[int]bool // seqs whose payloads are redacted
	// RedactDoc renders a ledger.redact payload; nil uses the correct form.
	RedactDoc func(payloadHash ledger.Hash, command string) string
}

// GenerateWith is Generate with full control.
func GenerateWith(cfg Config) (*Ledger, error) {
	n, checkpointSizes, redact := cfg.N, cfg.Checkpoints, cfg.Redact
	if cfg.RedactDoc == nil {
		cfg.RedactDoc = func(h ledger.Hash, cmd string) string {
			return fmt.Sprintf(`{"kind":"ledger.redact","payload_hash_redacted":%q,"command_id":%q,"reason_code":"test"}`, h, cmd)
		}
	}
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize) // test-only key
	signer, err := ledger.NewSigner(KeyName, seed)
	if err != nil {
		return nil, err
	}
	vkey, err := note.NewEd25519VerifierKey(KeyName, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	want := map[int]bool{}
	for _, s := range checkpointSizes {
		want[s] = true
	}
	l := &Ledger{VerifierKey: vkey}
	head := ledger.NewHead(Tenant)
	salts := &seededReader{state: 7}
	t0 := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	var redactions []ledger.Hash
	total := n + len(redact)
	for i := 0; i < total; i++ {
		kind := kinds[i%len(kinds)]
		doc := payloadDoc(kind, i, Canary)
		if i >= n {
			kind = "ledger.redact"
			doc = cfg.RedactDoc(redactions[i-n], RedactCommand)
		}
		p, err := ledger.NewPayload([]byte(doc), salts)
		if err != nil {
			return nil, err
		}
		e, h, err := head.Append(kind, t0.Add(time.Duration(i)*time.Millisecond), refsFor(i), 1, p)
		if err != nil {
			return nil, err
		}
		line := ledger.ExportLine{Entry: e, EntryHash: h, Payload: &p}
		if i < n && redact[i] {
			line.Payload, line.RedactedBy = nil, RedactCommand
			redactions = append(redactions, e.PayloadHash)
		}
		b, err := ledger.MarshalExportLine(line)
		if err != nil {
			return nil, err
		}
		l.LineStarts = append(l.LineStarts, buf.Len())
		buf.Write(b)
		buf.WriteByte('\n')
		if want[i+1] {
			cp := ledger.Checkpoint{Origin: Origin, Size: head.NextSeq,
				Root: head.Range.Root(), Chain: head.Hash, Time: t0}
			msg, err := ledger.SignCheckpoint(cp, signer)
			if err != nil {
				return nil, err
			}
			l.Checkpoints = append(l.Checkpoints, msg)
		}
	}
	l.Export = buf.Bytes()
	return l, nil
}

// LineOf returns the entry (line index) that contains byte offset off.
func (l *Ledger) LineOf(off int) int {
	lo, hi := 0, len(l.LineStarts)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if l.LineStarts[mid] <= off {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo
}

func payloadDoc(kind string, i int, note string) string {
	return fmt.Sprintf(`{"kind":%q,"i":%d,"score":%g,"note":%q}`, kind, i, float64(i%97)/97, note)
}

func refsFor(i int) []string { return []string{fmt.Sprintf("01JF3Q8M2N4P6R8T0V2X4Z%04d", i%10000)} }

// Fork takes the canonical lines of an export prefix and appends n new,
// self-consistent entries whose payloads differ from Generate's: every hash
// and link is valid, so only a signed checkpoint reveals the fork.
func Fork(prefix []byte, n int) ([]byte, error) {
	head := ledger.NewHead(Tenant)
	for _, line := range bytes.Split(bytes.TrimSuffix(prefix, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		l, err := ledger.UnmarshalExportLine(line)
		if err != nil {
			return nil, err
		}
		head.Range.Append(l.EntryHash)
		head.Hash = l.EntryHash
		head.NextSeq++
	}
	out := append([]byte{}, prefix...)
	salts := &seededReader{state: 99}
	t0 := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	for j := 0; j < n; j++ {
		i := int(head.NextSeq)
		kind := kinds[i%len(kinds)]
		p, err := ledger.NewPayload([]byte(payloadDoc(kind, i, "fork")), salts)
		if err != nil {
			return nil, err
		}
		e, h, err := head.Append(kind, t0.Add(time.Duration(i)*time.Millisecond), refsFor(i), 1, p)
		if err != nil {
			return nil, err
		}
		b, err := ledger.MarshalExportLine(ledger.ExportLine{Entry: e, EntryHash: h, Payload: &p})
		if err != nil {
			return nil, err
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}
