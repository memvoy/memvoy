// Package verify checks a ledger export against the design §7.8 algorithm:
// every payload against its hash, every entry against its hash and the one
// before it, and the running Merkle root and head against signed checkpoints.
// It is shared by the public memvoy-verify CLI and memvoy-control.
//
// The package reads from an io.Reader and never logs; failures name the
// entry by seq and kind only.
package verify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/memvoy/memvoy/go/ledger"
	"golang.org/x/mod/sumdb/note"
)

// MaxLineBytes bounds one export line; payloads are at most 64 KiB (PC-13),
// so this leaves ample room while keeping memory bounded.
const MaxLineBytes = 4 << 20

// Code is a stable, snake_case failure code (CONVENTIONS G3).
type Code string

// Failure codes.
const (
	CodeUnreadableLine      Code = "unreadable_line"
	CodeMissingEntry        Code = "missing_entry"
	CodePayloadChanged      Code = "payload_changed"
	CodePayloadNotCanonical Code = "payload_not_canonical"
	CodeChainBroken         Code = "chain_broken"
	CodeEntryChanged        Code = "entry_changed"
	CodeTenantMismatch      Code = "tenant_mismatch"
	CodeCheckpointMismatch  Code = "checkpoint_mismatch"
	CodeCheckpointInvalid   Code = "checkpoint_invalid"
	CodeExportTruncated     Code = "export_truncated"
	CodeEmptyExport         Code = "empty_export"
	CodeRedactionUnattested Code = "redaction_unattested"
)

// RedactKind is the entry that records a redaction (design §7.4). Its payload
// names the redacted payload hash and the approved command that removed it.
const RedactKind = "ledger.redact"

var (
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reULID  = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	// reOrigin is the §7.5 origin line: memvoy.local/<install ULID>/<tenant UUID>.
	reOrigin = regexp.MustCompile(`^memvoy\.local/[0-7][0-9A-HJKMNP-TV-Z]{25}/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
)

// redactAttestation decodes a ledger.redact payload strictly: exactly the keys
// kind ("ledger.redact"), payload_hash_redacted (64 lowercase hex) and
// command_id (ULID), plus an optional reason_code string, and nothing else. It returns the match key.
func redactAttestation(payload []byte) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return "", false
	}
	var ph, cmd, kind string
	for k, raw := range m {
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return "", false
		}
		switch k {
		case "payload_hash_redacted":
			ph = v
		case "command_id":
			cmd = v
		case "reason_code":
		case "kind": // required: every ledgered payload names its kind (specs/m02-ledger-formats.md)
			kind = v
		default:
			return "", false
		}
	}
	if kind != RedactKind || !reHex64.MatchString(ph) || !reULID.MatchString(cmd) {
		return "", false
	}
	return ph + " " + cmd, true
}

var reKind = regexp.MustCompile(`^[a-z][a-z_]*(\.[a-z][a-z_]*)*$`)

// Failure is the first problem found. Its message has the §7.8 form, e.g.
// "entry seq=12 kind=memory.read: payload changed (stored payload hash mismatch)".
type Failure struct {
	Code Code
	Seq  uint64 // the entry (or, for checkpoints, the tree size) concerned
	Kind string // entry kind, only when it is a well-formed kind name
	Msg  string
}

func (f *Failure) Error() string {
	switch f.Code {
	case CodeCheckpointMismatch, CodeCheckpointInvalid, CodeExportTruncated:
		return fmt.Sprintf("checkpoint tree_size=%d: %s", f.Seq, f.Msg)
	case CodeEmptyExport:
		return f.Msg
	}
	if f.Kind != "" {
		return fmt.Sprintf("entry seq=%d kind=%s: %s", f.Seq, f.Kind, f.Msg)
	}
	return fmt.Sprintf("entry seq=%d: %s", f.Seq, f.Msg)
}

// Redaction is an entry whose payload was removed by an approved command
// (§7.4). It is reported, not treated as tampering.
type Redaction struct {
	Seq        uint64
	RedactedBy string
}

// Result summarizes a successful verification.
type Result struct {
	Entries     uint64
	Head        ledger.Hash
	Root        ledger.Hash
	Checkpoints int // signed checkpoints matched
	// SignedThrough is the largest tree size covered by a matched checkpoint
	// (0 when none). Entries at seq >= SignedThrough are internally consistent
	// but not proven: anyone holding the export could have rewritten them.
	SignedThrough uint64
	Redactions    []Redaction
}

// Options configures Export.
type Options struct {
	// Checkpoints are C2SP signed notes; each must be signed by a key in
	// Trusted, name Origin as its log, and match the export at its tree size.
	Checkpoints [][]byte
	Trusted     note.Verifiers
	// Origin is the log being verified: memvoy.local/<install ULID>/<tenant>.
	// Required when Checkpoints are given; its tenant must match the entries.
	Origin string
	// AllowUnsignedTail lets a ledger.redact entry beyond the last checkpoint
	// attest a redaction. Off by default: only signed history attests.
	AllowUnsignedTail bool
}

type checkpoint struct {
	cp ledger.Checkpoint
}

// Export verifies a full export (seq 0 onwards, one canonical line per entry).
// It returns a *Failure for the first problem, or another error for I/O or
// configuration problems.
func Export(ctx context.Context, r io.Reader, opts Options) (Result, error) {
	cps, err := openCheckpoints(opts)
	if err != nil {
		return Result{}, err
	}
	var (
		res      Result
		pending  = map[string]uint64{} // redacted payload+command -> seq of the redacted entry
		attested = map[string]uint64{} // payload+command -> seq of the earliest ledger.redact naming it
		head     *ledger.Head
		next     = 0 // index into cps
		br       = bufio.NewReaderSize(r, 64<<10)
	)
	for seq := uint64(0); ; seq++ {
		if seq%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		line, err := readLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				return Result{}, &Failure{Code: CodeUnreadableLine, Seq: seq, Msg: "line too long"}
			}
			return Result{}, fmt.Errorf("verify read: %w", err)
		}
		l, err := ledger.UnmarshalExportLine(line)
		if err != nil {
			return Result{}, &Failure{Code: CodeUnreadableLine, Seq: seq, Msg: "unreadable export line (" + strings.TrimPrefix(err.Error(), "ledger: ") + ")"}
		}
		kind := ""
		if reKind.MatchString(l.Entry.Kind) {
			kind = l.Entry.Kind
		}
		fail := func(c Code, msg string) error { return &Failure{Code: c, Seq: seq, Kind: kind, Msg: msg} }
		if head == nil {
			if len(cps) > 0 && originTenant(opts.Origin) != l.Entry.Tenant {
				return Result{}, fail(CodeTenantMismatch, "entries belong to another tenant than the checkpoint origin")
			}
			head = ledger.NewHead(l.Entry.Tenant)
		}
		if l.Entry.Tenant != head.Tenant {
			return Result{}, fail(CodeTenantMismatch, "entry belongs to another tenant")
		}
		if l.Payload == nil {
			res.Redactions = append(res.Redactions, Redaction{Seq: seq, RedactedBy: l.RedactedBy})
			pending[l.Entry.PayloadHash.String()+" "+l.RedactedBy] = seq
		} else if err := l.Payload.Check(l.Entry.PayloadHash); err != nil {
			if errors.Is(err, ledger.ErrNotCanonical) {
				return Result{}, fail(CodePayloadNotCanonical, "payload not canonical")
			}
			return Result{}, fail(CodePayloadChanged, "payload changed (stored payload hash mismatch)")
		}
		switch err := ledger.Link(head.Hash, seq, &l.Entry, l.EntryHash); {
		case errors.Is(err, ledger.ErrMissingEntry):
			return Result{}, fail(CodeMissingEntry, "missing or extra entry")
		case errors.Is(err, ledger.ErrChainBroken):
			return Result{}, fail(CodeChainBroken, "chain broken (prev_hash does not match the previous entry)")
		case err != nil:
			return Result{}, fail(CodeEntryChanged, "entry changed (stored entry hash mismatch)")
		}
		if l.Entry.Kind == RedactKind && l.Payload != nil {
			if key, ok := redactAttestation(l.Payload.Bytes); ok {
				if _, seen := attested[key]; !seen {
					attested[key] = seq
				}
			}
		}
		head.Range.Append(l.EntryHash)
		head.Hash = l.EntryHash
		head.NextSeq++
		for next < len(cps) && cps[next].cp.Size == head.NextSeq {
			cp := cps[next].cp
			if cp.Root != head.Range.Root() || cp.Chain != head.Hash {
				return Result{}, &Failure{Code: CodeCheckpointMismatch, Seq: cp.Size, Msg: "checkpoint mismatch (signed root or chain head differs from the export)"}
			}
			res.Checkpoints++
			res.SignedThrough = cp.Size
			next++
		}
	}
	if head == nil {
		return Result{}, &Failure{Code: CodeEmptyExport, Msg: "export has no entries"}
	}
	if next < len(cps) {
		return Result{}, &Failure{Code: CodeExportTruncated, Seq: cps[next].cp.Size,
			Msg: fmt.Sprintf("export ends at %d entries, before this signed checkpoint", head.NextSeq)}
	}
	first := ^uint64(0)
	for key, seq := range pending {
		at, ok := attested[key]
		if ok && (at < res.SignedThrough || opts.AllowUnsignedTail) {
			continue
		}
		first = min(first, seq)
	}
	if first != ^uint64(0) {
		return Result{}, &Failure{Code: CodeRedactionUnattested, Seq: first,
			Msg: "payload redacted without a matching ledger.redact entry in signed history"}
	}
	res.Entries, res.Head, res.Root = head.NextSeq, head.Hash, head.Range.Root()
	return res, nil
}

func openCheckpoints(opts Options) ([]checkpoint, error) {
	if len(opts.Checkpoints) > 0 && (opts.Trusted == nil || originTenant(opts.Origin) == "") {
		return nil, ErrConfig
	}
	var out []checkpoint
	for _, msg := range opts.Checkpoints {
		cp, _, err := ledger.OpenCheckpoint(msg, opts.Trusted, opts.Origin)
		if err != nil {
			size := uint64(0)
			if p, perr := ledger.ParseCheckpoint(noteBody(msg)); perr == nil {
				size = p.Size
			}
			if errors.Is(err, ledger.ErrCheckpointOrigin) {
				return nil, &Failure{Code: CodeCheckpointMismatch, Seq: size, Msg: "checkpoint is for another log (origin mismatch)"}
			}
			return nil, &Failure{Code: CodeCheckpointInvalid, Seq: size, Msg: "checkpoint signature not valid for any trusted key"}
		}
		if cp.Size == 0 {
			continue // an empty tree commits to nothing
		}
		out = append(out, checkpoint{cp: cp})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].cp.Size < out[j].cp.Size })
	return out, nil
}

// noteBody returns the text before the signature block, for error reporting only.
func noteBody(msg []byte) string {
	if i := bytes.Index(msg, []byte("\n\n")); i >= 0 {
		return string(msg[:i+1])
	}
	return ""
}

var errLineTooLong = errors.New("verify: line too long")

// originTenant returns the tenant of a well-formed origin, or "".
func originTenant(origin string) string {
	m := reOrigin.FindStringSubmatch(origin)
	if m == nil {
		return ""
	}
	return m[1]
}

// ErrConfig means checkpoints were given without trusted keys or a valid origin.
var ErrConfig = errors.New("verify: checkpoints need trusted keys and an origin")

// readLine returns one line without its trailing newline. A final line
// without a newline is accepted.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxLineBytes {
			return nil, errLineTooLong
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return buf, nil
		default:
			return nil, err
		}
	}
}
