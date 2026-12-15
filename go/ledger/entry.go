package ledger

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// Entry format constants (design §7.2, §4.5). The verifier must keep
// supporting every V ever shipped.
const (
	EntryVersion = 1
	AlgSHA256    = "sha256"
	// AtLayout is server time in UTC with exactly microseconds.
	AtLayout = "2006-01-02T15:04:05.000000Z"
)

var (
	reAt     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$`)
	reKind   = regexp.MustCompile(`^[a-z][a-z_]*(\.[a-z][a-z_]*)*$`)
	reULID   = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	reTenant = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Entry is the hashed part of a ledger entry: exactly the fields of the
// design §7.2 entry_object. JSON names match the object; JCS orders them.
type Entry struct {
	Alg           string   `json:"alg"`
	At            string   `json:"at"`
	Kind          string   `json:"kind"`
	PayloadHash   Hash     `json:"payload_hash"`
	PrevHash      Hash     `json:"prev_hash"`
	Refs          []string `json:"refs"`
	SchemaVersion int      `json:"schema_version"`
	Seq           uint64   `json:"seq"`
	Tenant        string   `json:"tenant"`
	V             int      `json:"v"`
}

// FormatAt renders a server timestamp the way entries store it.
func FormatAt(t time.Time) string { return t.UTC().Format(AtLayout) }

// Validate checks every §7.2 rule that is not a hash: field formats, sorted
// unique refs, and integer ranges JCS can carry. Errors name the field only.
func (e *Entry) Validate() error {
	switch {
	case e.V != EntryVersion:
		return fmt.Errorf("ledger: unsupported entry version %d", e.V)
	case e.Alg != AlgSHA256:
		return errors.New("ledger: unsupported alg")
	case !reAt.MatchString(e.At):
		return errors.New("ledger: at must be UTC with exactly microseconds")
	case !reKind.MatchString(e.Kind):
		return errors.New("ledger: invalid kind")
	case !reTenant.MatchString(e.Tenant):
		return errors.New("ledger: invalid tenant")
	case e.Seq > MaxSafeInteger:
		return errors.New("ledger: seq outside JCS integer range")
	case e.SchemaVersion < 1 || int64(e.SchemaVersion) > MaxSafeInteger:
		return errors.New("ledger: invalid schema_version")
	case e.Refs == nil:
		return errors.New("ledger: refs must be an array, not null")
	case e.Seq == 0 && e.PrevHash != ZeroHash:
		return errors.New("ledger: prev_hash of seq 0 must be zero")
	}
	if _, err := time.Parse(AtLayout, e.At); err != nil {
		return errors.New("ledger: at is not a valid time")
	}
	for i, r := range e.Refs {
		if !reULID.MatchString(r) {
			return fmt.Errorf("ledger: refs[%d] is not a ULID", i)
		}
		if i > 0 && e.Refs[i-1] >= r {
			return errors.New("ledger: refs must be sorted and unique")
		}
	}
	return nil
}

// SortRefs sorts and de-duplicates refs in place-compatible form.
func SortRefs(refs []string) []string {
	out := append([]string{}, refs...)
	sort.Strings(out)
	j := 0
	for i, r := range out {
		if i == 0 || r != out[j-1] {
			out[j] = r
			j++
		}
	}
	return out[:j]
}

// Canonical returns JCS(entry_object), the bytes the entry hash covers.
func (e *Entry) Canonical() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return e.appendJSON(nil, nil), nil
}

// appendJSON writes the entry object in RFC 8785 form, with entry_hash added
// when h is not nil (the export-line form). It is only called after
// Validate: every string field is then limited to characters JCS writes
// verbatim, every integer is within ±(2^53-1), and the keys below are in JCS
// (UTF-16) order. TestFastCanonicalMatchesGeneric checks it against the
// generic canonicalizer.
func (e *Entry) appendJSON(b []byte, h *Hash) []byte {
	b = append(b, `{"alg":"`...)
	b = append(b, e.Alg...)
	b = append(b, `","at":"`...)
	b = append(b, e.At...)
	if h != nil {
		b = append(b, `","entry_hash":"`...)
		b = hex.AppendEncode(b, h[:])
	}
	b = append(b, `","kind":"`...)
	b = append(b, e.Kind...)
	b = append(b, `","payload_hash":"`...)
	b = hex.AppendEncode(b, e.PayloadHash[:])
	b = append(b, `","prev_hash":"`...)
	b = hex.AppendEncode(b, e.PrevHash[:])
	b = append(b, `","refs":[`...)
	for i, r := range e.Refs {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, r...)
		b = append(b, '"')
	}
	b = append(b, `],"schema_version":`...)
	b = strconv.AppendInt(b, int64(e.SchemaVersion), 10)
	b = append(b, `,"seq":`...)
	b = strconv.AppendUint(b, e.Seq, 10)
	b = append(b, `,"tenant":"`...)
	b = append(b, e.Tenant...)
	b = append(b, `","v":`...)
	b = strconv.AppendInt(b, int64(e.V), 10)
	return append(b, '}')
}

// Hash returns entry_hash = SHA-256(0x00 || JCS(entry_object)).
func (e *Entry) Hash() (Hash, error) {
	c, err := e.Canonical()
	if err != nil {
		return Hash{}, err
	}
	return LeafHash(c), nil
}
