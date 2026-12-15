// Package verify checks a ledger against the design §7.8 algorithm: every
// payload against its hash, every entry against its hash and the one before
// it, and the running Merkle root and head against signed checkpoints. It
// follows signed key rotations (§7.9), acknowledges recorded restores
// (§7.11) and can start from an anchored checkpoint instead of seq 0. It is
// shared by the public memvoy-verify CLI and memvoy-control.
//
// The package reads entries from a Source and never logs or opens files;
// failures name the entry by seq and kind only.
package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/anchor"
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
	CodeRangeInvalid        Code = "range_invalid"
	CodeKeyRotationInvalid  Code = "key_rotation_invalid"
	CodeKeyRotationUnsigned Code = "key_rotation_unsigned"
	CodeRestoreInvalid      Code = "restore_invalid"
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

// RedactAttestation decodes a ledger.redact payload strictly: exactly the
// keys kind ("ledger.redact"), payload_hash_redacted (64 lowercase hex) and
// command_id (ULID), plus an optional reason_code string, and nothing else.
// It returns the redaction it attests as "<payload hash> <command id>", the
// key verify matches a redacted payload against. Tools that check
// redactions outside Run (e.g. over archived ledger days) use it so they
// accept exactly what Run accepts.
func RedactAttestation(payload []byte) (string, bool) {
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
	case CodeCheckpointMismatch, CodeCheckpointInvalid, CodeExportTruncated, CodeRangeInvalid, CodeKeyRotationUnsigned:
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

// Rotation is a ledger.key_rotate entry (§7.9). SignedAt is the tree size
// of the old-key checkpoint that made it take effect, or 0 while it is in
// the unsigned tail (trust has not moved to the new key).
type Rotation struct {
	Seq      uint64
	OldKey   string
	NewKey   string
	SignedAt uint64
}

// Restore is an acknowledged database restore (§7.11): entries from
// ReissuedFrom on were issued again after the database lost its tail.
// LostCheckpoints counts unanchored checkpoints of the lost history that
// were supplied and accepted because of this entry; LostEntries is a lower
// bound on the entries lost (0 when no lost checkpoint was supplied).
type Restore struct {
	Seq             uint64
	ReissuedFrom    uint64
	LostCheckpoints int
	LostEntries     uint64
}

// Status is the overall verdict of a successful run.
type Status string

// Statuses. Only StatusVerified is a clean run.
const (
	// StatusVerified: every entry is covered by a signed checkpoint and no
	// restore was recorded.
	StatusVerified Status = "verified"
	// StatusAcknowledgedRestore: every entry is signed, but the ledger
	// records a restore; entries were lost and re-issued.
	StatusAcknowledgedRestore Status = "acknowledged_restore"
	// StatusUnsignedTail: entries at seq >= SignedThrough are internally
	// consistent but not proven.
	StatusUnsignedTail Status = "unsigned_tail"
)

// Result summarizes a successful verification.
type Result struct {
	Start       uint64 // first seq checked (Options.From's tree size, else 0)
	Entries     uint64 // tree size reached: last seq + 1
	Head        ledger.Hash
	Root        ledger.Hash
	Checkpoints int // signed checkpoints matched
	// SignedThrough is the largest tree size covered by a matched checkpoint
	// (0 when none). Entries at seq >= SignedThrough are internally consistent
	// but not proven: anyone holding the export could have rewritten them.
	// Callers must require SignedThrough == Entries before showing "verified";
	// Status does that.
	SignedThrough uint64
	Redactions    []Redaction
	Rotations     []Rotation
	Restores      []Restore
}

// Status returns the verdict. Show "verified" only for StatusVerified: an
// acknowledged restore must stay visibly distinct from a clean run.
func (r Result) Status() Status {
	switch {
	case r.SignedThrough < r.Entries:
		return StatusUnsignedTail
	case len(r.Restores) > 0:
		return StatusAcknowledgedRestore
	}
	return StatusVerified
}

// Start is an anchored checkpoint to verify from instead of seq 0: the
// signed note and its .range sidecar (anchor.ParseRange).
type Start struct {
	Checkpoint []byte
	Range      []byte
}

// Options configures Run and Export.
type Options struct {
	// Checkpoints are C2SP signed notes that must match the ledger at their
	// tree size: anchored checkpoints, or ones the user pinned. Each must be
	// signed by a key trusted at that point and name Origin as its log.
	Checkpoints [][]byte
	// Unanchored are checkpoints that were never anchored (e.g. from the
	// database). Like Checkpoints, except that one signed before a
	// ledger.restore and covering re-issued seqs may disagree with the new
	// history: it is counted as lost, not failed (§7.11). Only the latest
	// restore before the checkpoint's tree size is consulted; losses that
	// only an earlier restore explains fail closed.
	Unanchored [][]byte
	// Trusted are the keys valid at the start: the trust.json pin when
	// verifying from seq 0, or the keys a previous full run reached when
	// verifying From a checkpoint. Signed ledger.key_rotate entries move
	// trust forward from there.
	Trusted note.Verifiers
	// Origin is the log being verified: memvoy.local/<install ULID>/<tenant>.
	// Required with checkpoints or From; its tenant must match the entries.
	Origin string
	// From starts verification at an anchored checkpoint. Entries before its
	// tree size are skipped if the source yields them.
	From *Start
	// AllowUnsignedTail lets a ledger.redact entry beyond the last checkpoint
	// attest a redaction. Off by default: only signed history attests.
	AllowUnsignedTail bool
}

type checkpoint struct {
	msg      []byte
	size     uint64 // from the unverified body, for ordering only
	anchored bool
}

// Export verifies an export (one canonical line per entry). It is
// Run(ctx, ExportSource(r), opts).
func Export(ctx context.Context, r io.Reader, opts Options) (Result, error) {
	return Run(ctx, ExportSource(r), opts)
}

// run holds the state of one verification.
type run struct {
	opts     Options
	res      Result
	trust    trust
	head     *ledger.Head
	cps      []checkpoint
	next     int               // index into cps
	pending  map[string]uint64 // redacted payload+command -> seq of the redacted entry
	attested map[string]uint64 // payload+command -> seq of the earliest ledger.redact naming it
	restore  *restore          // latest ledger.restore seen
	seen     bool              // an entry has been checked
}

// Run verifies the entries src yields. It returns a *Failure for the first
// problem, or another error for I/O or configuration problems.
func Run(ctx context.Context, src Source, opts Options) (Result, error) {
	if c, ok := src.(io.Closer); ok {
		defer func() { _ = c.Close() }() // read-only source: a close error changes no verdict
	}
	v := &run{opts: opts, trust: trust{initial: opts.Trusted},
		pending: map[string]uint64{}, attested: map[string]uint64{}}
	if err := v.load(); err != nil {
		return Result{}, err
	}
	if opts.From != nil {
		if err := v.start(); err != nil {
			return Result{}, err
		}
	}
	for n := 0; ; n++ {
		if n%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		l, err := src.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, err
		}
		if opts.From != nil && !v.seen && l.Entry.Seq < v.head.NextSeq {
			continue // before the start checkpoint: covered by its signed root
		}
		v.seen = true
		if err := v.entry(&l); err != nil {
			return Result{}, err
		}
	}
	return v.finish()
}

func (v *run) load() error {
	n := len(v.opts.Checkpoints) + len(v.opts.Unanchored)
	if (n > 0 || v.opts.From != nil) && (v.opts.Trusted == nil || originTenant(v.opts.Origin) == "") {
		return ErrConfig
	}
	var otherLog []uint64
	add := func(msgs [][]byte, anchored bool) {
		for _, msg := range msgs {
			size := uint64(0)
			if p, err := ledger.ParseCheckpoint(noteBody(msg)); err == nil {
				size = p.Size
				if p.Origin != v.opts.Origin {
					otherLog = append(otherLog, size)
				}
			}
			v.cps = append(v.cps, checkpoint{msg: msg, size: size, anchored: anchored})
		}
	}
	add(v.opts.Checkpoints, true)
	add(v.opts.Unanchored, false)
	sort.SliceStable(v.cps, func(i, j int) bool { return v.cps[i].size < v.cps[j].size })
	// Signatures are checked in chain order, as trust moves with rotations,
	// but a checkpoint naming another log is reported before any entry.
	if len(otherLog) > 0 {
		return &Failure{Code: CodeCheckpointMismatch, Seq: slices.Min(otherLog), Msg: "checkpoint is for another log (origin mismatch)"}
	}
	// An empty tree commits to nothing, but its signature must still be valid.
	for v.next < len(v.cps) && v.cps[v.next].size == 0 {
		if _, _, err := v.open(v.cps[v.next]); err != nil {
			return err
		}
		v.next++
	}
	return nil
}

// open checks a checkpoint's signature with the keys trusted now and its
// origin.
func (v *run) open(c checkpoint) (ledger.Checkpoint, *note.Note, error) {
	cp, n, err := ledger.OpenCheckpoint(c.msg, v.trust.verifiers(), v.opts.Origin)
	switch {
	case errors.Is(err, ledger.ErrCheckpointOrigin):
		return cp, nil, &Failure{Code: CodeCheckpointMismatch, Seq: c.size, Msg: "checkpoint is for another log (origin mismatch)"}
	case err != nil:
		return cp, nil, &Failure{Code: CodeCheckpointInvalid, Seq: c.size, Msg: "checkpoint signature not valid for any trusted key"}
	}
	return cp, n, nil
}

// start sets the head from Options.From: a signed checkpoint and its .range.
func (v *run) start() error {
	c := checkpoint{msg: v.opts.From.Checkpoint, anchored: true}
	if p, err := ledger.ParseCheckpoint(noteBody(c.msg)); err == nil {
		c.size = p.Size
	}
	cp, _, err := v.open(c)
	if err != nil {
		return err
	}
	cr, err := anchor.ParseRange(v.opts.From.Range, cp)
	if err != nil {
		return &Failure{Code: CodeRangeInvalid, Seq: cp.Size, Msg: "range sidecar does not match the signed checkpoint"}
	}
	v.head = &ledger.Head{Tenant: originTenant(v.opts.Origin), NextSeq: cp.Size, Hash: cp.Chain, Range: cr}
	v.res.Start, v.res.SignedThrough = cp.Size, cp.Size
	v.res.Checkpoints++
	// Checkpoints before the start are skipped: they cannot be compared, and
	// the keys that signed them may predate the trust given. One at the start
	// must agree with it.
	for v.next < len(v.cps) && v.cps[v.next].size <= cp.Size {
		if c := v.cps[v.next]; c.size == cp.Size {
			if _, err := v.checkpointAt(c); err != nil {
				return err
			}
		}
		v.next++
	}
	return nil
}

func (v *run) entry(l *ledger.ExportLine) error {
	seq := l.Entry.Seq
	if v.head != nil {
		seq = v.head.NextSeq
	}
	kind := ""
	if reKind.MatchString(l.Entry.Kind) {
		kind = l.Entry.Kind
	}
	fail := func(c Code, msg string) error { return &Failure{Code: c, Seq: seq, Kind: kind, Msg: msg} }
	if v.head == nil {
		if len(v.cps) > 0 && originTenant(v.opts.Origin) != l.Entry.Tenant {
			return fail(CodeTenantMismatch, "entries belong to another tenant than the checkpoint origin")
		}
		v.head = ledger.NewHead(l.Entry.Tenant)
		seq = 0
	}
	if l.Entry.Tenant != v.head.Tenant {
		return fail(CodeTenantMismatch, "entry belongs to another tenant")
	}
	if l.Payload == nil {
		v.res.Redactions = append(v.res.Redactions, Redaction{Seq: seq, RedactedBy: l.RedactedBy})
		v.pending[l.Entry.PayloadHash.String()+" "+l.RedactedBy] = seq
	} else if err := l.Payload.Check(l.Entry.PayloadHash); err != nil {
		if errors.Is(err, ledger.ErrNotCanonical) {
			return fail(CodePayloadNotCanonical, "payload not canonical")
		}
		return fail(CodePayloadChanged, "payload changed (stored payload hash mismatch)")
	}
	switch err := ledger.Link(v.head.Hash, seq, &l.Entry, l.EntryHash); {
	case errors.Is(err, ledger.ErrMissingEntry):
		return fail(CodeMissingEntry, "missing or extra entry")
	case errors.Is(err, ledger.ErrChainBroken):
		return fail(CodeChainBroken, "chain broken (prev_hash does not match the previous entry)")
	case err != nil:
		return fail(CodeEntryChanged, "entry changed (stored entry hash mismatch)")
	}
	switch l.Entry.Kind {
	case RedactKind:
		if l.Payload != nil {
			if key, ok := RedactAttestation(l.Payload.Bytes); ok {
				if _, seen := v.attested[key]; !seen {
					v.attested[key] = seq
				}
			}
		}
	case KeyRotateKind:
		r, ok := parseRotation(l)
		switch {
		case !ok:
			return fail(CodeKeyRotationInvalid, "key rotation malformed or redacted")
		case v.trust.pending != nil:
			return fail(CodeKeyRotationInvalid, "key rotation before the previous rotation was signed")
		case v.trust.current != nil && v.trust.current.Name() != r.oldName:
			return fail(CodeKeyRotationInvalid, "key rotation does not replace the current key")
		}
		v.trust.pending = r
		v.res.Rotations = append(v.res.Rotations, Rotation{Seq: seq, OldKey: r.oldName, NewKey: r.newName})
	case RestoreKind:
		r, ok := parseRestore(l, v.head.Hash)
		if !ok {
			return fail(CodeRestoreInvalid, "restore entry malformed or inconsistent with the chain")
		}
		v.res.Restores = append(v.res.Restores, Restore{Seq: seq, ReissuedFrom: r.reissuedFrom})
		r.res = &v.res.Restores[len(v.res.Restores)-1]
		v.restore = r
	}
	v.head.Range.Append(l.EntryHash)
	v.head.Hash = l.EntryHash
	v.head.NextSeq++
	v.res.Entries = v.head.NextSeq
	return v.checkpointsAtHead()
}

// checkpointsAtHead checks every checkpoint at the current tree size, then
// lets a signed rotation take effect.
func (v *run) checkpointsAtHead() error {
	signed := false
	for v.next < len(v.cps) && v.cps[v.next].size == v.head.NextSeq {
		matched, err := v.checkpointAt(v.cps[v.next])
		if err != nil {
			return err
		}
		signed = signed || matched
		v.next++
	}
	if signed && v.trust.pending != nil {
		v.trust.current, v.trust.pending = v.trust.pending.verifier, nil
		v.res.Rotations[len(v.res.Rotations)-1].SignedAt = v.head.NextSeq
	}
	return nil
}

// checkpointAt verifies a checkpoint at the current tree size: it must
// match the head (matched) or be a lost checkpoint acknowledged by a restore.
func (v *run) checkpointAt(c checkpoint) (matched bool, err error) {
	cp, n, err := v.open(c)
	if err != nil {
		return false, err
	}
	if cp.Root == v.head.Range.Root() && cp.Chain == v.head.Hash {
		if p := v.trust.pending; p != nil && !signedBy(n, p.oldName) {
			return false, &Failure{Code: CodeKeyRotationUnsigned, Seq: c.size,
				Msg: fmt.Sprintf("checkpoint covering the key rotation at seq %d is not signed by the key it replaces", p.seq)}
		}
		if v.opts.From == nil || !bytes.Equal(c.msg, v.opts.From.Checkpoint) {
			v.res.Checkpoints++
		}
		v.res.SignedThrough = cp.Size
		return true, nil
	}
	if v.lost(c, cp) {
		return false, nil
	}
	return false, &Failure{Code: CodeCheckpointMismatch, Seq: cp.Size, Msg: "checkpoint mismatch (signed root or chain head differs from the export)"}
}

// lost reports whether a checkpoint that disagrees with the history belongs
// to the history a recorded restore lost (§7.11): never anchored, covering
// re-issued seqs, and signed before the restore. Checkpoint times have
// whole seconds, so it must be signed before the second the restore entry
// was written in; one from that same second is never acknowledged.
//
// Only the latest restore seen so far is consulted. A lost checkpoint that
// only an earlier restore could explain fails closed (checkpoint_mismatch):
// supply the unanchored checkpoints of one restore at a time, or verify
// From an anchor after the earlier restore.
func (v *run) lost(c checkpoint, cp ledger.Checkpoint) bool {
	r := v.restore
	if c.anchored || r == nil || cp.Size <= r.reissuedFrom || !cp.Time.Before(r.at.Truncate(time.Second)) {
		return false
	}
	r.res.LostCheckpoints++
	r.res.LostEntries = max(r.res.LostEntries, cp.Size-r.reissuedFrom)
	return true
}

func signedBy(n *note.Note, name string) bool {
	for _, s := range n.Sigs {
		if s.Name == name {
			return true
		}
	}
	return false
}

func (v *run) finish() (Result, error) {
	if v.head == nil {
		return Result{}, &Failure{Code: CodeEmptyExport, Msg: "export has no entries"}
	}
	for ; v.next < len(v.cps); v.next++ {
		c := v.cps[v.next]
		cp, _, err := v.open(c)
		if err != nil {
			return Result{}, err
		}
		if v.lost(c, cp) {
			continue
		}
		return Result{}, &Failure{Code: CodeExportTruncated, Seq: c.size,
			Msg: fmt.Sprintf("export ends at %d entries, before this signed checkpoint", v.head.NextSeq)}
	}
	first := ^uint64(0)
	for key, seq := range v.pending {
		at, ok := v.attested[key]
		if ok && (at < v.res.SignedThrough || v.opts.AllowUnsignedTail) {
			continue
		}
		first = min(first, seq)
	}
	if first != ^uint64(0) {
		return Result{}, &Failure{Code: CodeRedactionUnattested, Seq: first,
			Msg: "payload redacted without a matching ledger.redact entry in signed history"}
	}
	v.res.Entries, v.res.Head, v.res.Root = v.head.NextSeq, v.head.Hash, v.head.Range.Root()
	return v.res, nil
}

// noteBody returns the text before the signature block, for ordering and
// error reporting only.
func noteBody(msg []byte) string {
	if i := bytes.Index(msg, []byte("\n\n")); i >= 0 {
		return string(msg[:i+1])
	}
	return ""
}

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
