package verify

import (
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/schemas"
	"golang.org/x/mod/sumdb/note"
)

// Server-written entries that change how verification proceeds.
const (
	KeyRotateKind = "ledger.key_rotate" // design §7.9
	RestoreKind   = "ledger.restore"    // design §7.11
)

// decodeServer checks a ledgered server payload against its schema (exact,
// case-sensitive keys and value types; the payload is already canonical, so
// it has no duplicate keys) and returns its fields (CONVENTIONS G10).
func decodeServer(kind string, version int, payload []byte) (map[string]json.RawMessage, bool) {
	if schemas.ValidateLedgered(kind, version, payload) != nil {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return nil, false
	}
	return m, true
}

func str(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s) // types are schema-checked
	return s
}

func u64(raw json.RawMessage) uint64 {
	var n uint64
	_ = json.Unmarshal(raw, &n) // types are schema-checked
	return n
}

// rotation is a ledger.key_rotate entry.
type rotation struct {
	seq      uint64
	oldName  string
	newName  string
	verifier note.Verifier
}

func parseRotation(l *ledger.ExportLine) (*rotation, bool) {
	if l.Payload == nil {
		return nil, false // a rotation carries no personal data and must never be redacted
	}
	m, ok := decodeServer(KeyRotateKind, l.Entry.SchemaVersion, l.Payload.Bytes)
	if !ok {
		return nil, false
	}
	r := &rotation{seq: l.Entry.Seq, oldName: str(m["old_key_name"]), newName: str(m["new_key_name"])}
	v, err := note.NewVerifier(str(m["new_public_key"]))
	if err != nil || v.Name() != r.newName || r.oldName == r.newName ||
		!ledger.ValidKeyName(r.newName) || !ledger.ValidKeyName(r.oldName) {
		return nil, false
	}
	r.verifier = v
	return r, true
}

// trust is the set of keys checkpoints may be signed with at the current
// point of the chain (design §7.9).
type trust struct {
	initial note.Verifiers
	current note.Verifier // set once a rotation is signed
	pending *rotation     // a rotation not yet covered by a checkpoint
}

func (t *trust) verifiers() note.Verifiers {
	if t.current != nil {
		return note.VerifierList(t.current)
	}
	return t.initial
}

// restore is a ledger.restore entry.
type restore struct {
	seq          uint64
	reissuedFrom uint64
	at           time.Time
	res          *Restore
}

// parseRestore decodes and checks a ledger.restore entry against the chain:
// it is the first entry after the restore (seq == reissued_from_seq ==
// max(db_head_before.next_seq, anchored_tree_size)), and when the database
// head was not behind the anchors, its head hash is the previous entry's.
func parseRestore(l *ledger.ExportLine, prev ledger.Hash) (*restore, bool) {
	if l.Payload == nil {
		return nil, false
	}
	m, ok := decodeServer(RestoreKind, l.Entry.SchemaVersion, l.Payload.Bytes)
	if !ok {
		return nil, false
	}
	var before map[string]json.RawMessage
	if json.Unmarshal(m["db_head_before"], &before) != nil {
		return nil, false
	}
	next, anchored, reissued := u64(before["next_seq"]), u64(m["anchored_tree_size"]), u64(m["reissued_from_seq"])
	if l.Entry.Seq != reissued || reissued != max(next, anchored) {
		return nil, false
	}
	if next == reissued {
		h, err := hex.DecodeString(str(before["head_hash"]))
		if err != nil || len(h) != len(prev) || ledger.Hash(h) != prev {
			return nil, false
		}
	}
	at, err := time.Parse(ledger.AtLayout, l.Entry.At)
	if err != nil {
		return nil, false
	}
	return &restore{seq: l.Entry.Seq, reissuedFrom: reissued, at: at}, true
}
