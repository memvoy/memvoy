package ledger

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
)

// ExportLine is one line of a ledger export or anchor segment (design §7.6,
// schemas/v1/ledger-entry.json): the entry object plus its hash, and the
// salt and payload in standard base64, or nulls once the payload is redacted.
//
// On disk each line is the RFC 8785 form of that object. Requiring canonical
// bytes and exact, case-sensitive key names means any change to a line is
// either caught here or changes a hashed value.
type ExportLine struct {
	Entry      Entry
	EntryHash  Hash
	Payload    *Payload // nil when redacted
	RedactedBy string   // command ULID when redacted
}

type exportEntry struct {
	Entry
	EntryHash Hash `json:"entry_hash"`
}

type exportWire struct {
	Entry      exportEntry `json:"entry"`
	Salt       *string     `json:"salt"`
	Payload    *string     `json:"payload"`
	RedactedBy string      `json:"redacted_by,omitempty"`
}

var reRedactedBy = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)

// Export-line decoding failures. Messages never include line content.
var (
	ErrLineMalformed    = errors.New("ledger: export line malformed")
	ErrLineNotCanonical = errors.New("ledger: export line not canonical")
	ErrLineRedaction    = errors.New("ledger: export line has an inconsistent redaction")
)

// MarshalExportLine renders one canonical export line (no trailing newline).
func MarshalExportLine(l ExportLine) ([]byte, error) {
	if err := l.Entry.Validate(); err != nil {
		return nil, err
	}
	if l.Payload == nil && !reRedactedBy.MatchString(l.RedactedBy) {
		return nil, ErrLineRedaction
	}
	return appendExportLine(nil, &l), nil
}

// appendExportLine writes the line in RFC 8785 form: keys in JCS order;
// base64 and ULID strings need no escaping.
func appendExportLine(b []byte, l *ExportLine) []byte {
	b = append(b, `{"entry":`...)
	b = l.Entry.appendJSON(b, &l.EntryHash)
	if l.Payload == nil {
		b = append(b, `,"payload":null,"redacted_by":"`...)
		b = append(b, l.RedactedBy...)
		return append(b, `","salt":null}`...)
	}
	b = append(b, `,"payload":"`...)
	b = base64.StdEncoding.AppendEncode(b, l.Payload.Bytes)
	b = append(b, `","salt":"`...)
	b = base64.StdEncoding.AppendEncode(b, l.Payload.Salt)
	return append(b, `"}`...)
}

// UnmarshalExportLine parses one export line strictly. The line must be
// byte-for-byte the canonical rendering of what it decodes to, which rejects
// unknown or differently-cased keys, duplicate keys, extra whitespace and
// non-canonical base64; half-redacted lines are rejected too.
func UnmarshalExportLine(b []byte) (ExportLine, error) {
	var w exportWire
	if err := json.Unmarshal(b, &w); err != nil {
		return ExportLine{}, ErrLineMalformed
	}
	l := ExportLine{Entry: w.Entry.Entry, EntryHash: w.Entry.EntryHash, RedactedBy: w.RedactedBy}
	switch {
	case w.Salt == nil && w.Payload == nil:
		if !reRedactedBy.MatchString(w.RedactedBy) {
			return ExportLine{}, ErrLineRedaction
		}
	case w.Salt != nil && w.Payload != nil && w.RedactedBy == "":
		salt, err1 := base64.StdEncoding.Strict().DecodeString(*w.Salt)
		payload, err2 := base64.StdEncoding.Strict().DecodeString(*w.Payload)
		if err1 != nil || err2 != nil {
			return ExportLine{}, ErrLineMalformed
		}
		l.Payload = &Payload{Salt: salt, Bytes: payload}
	default:
		return ExportLine{}, ErrLineRedaction
	}
	if err := l.Entry.Validate(); err != nil {
		return ExportLine{}, ErrLineMalformed
	}
	if !bytes.Equal(appendExportLine(make([]byte, 0, len(b)), &l), b) {
		return ExportLine{}, ErrLineNotCanonical
	}
	return l, nil
}

func encodeStd(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
