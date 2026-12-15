package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

// MaxSafeInteger is the largest integer JCS can carry exactly (design §5.13).
const MaxSafeInteger = 1<<53 - 1

// ErrNotCanonical is returned when stored bytes are not their own RFC 8785 form.
var ErrNotCanonical = errors.New("ledger: payload not canonical")

// Canonicalize returns the RFC 8785 (JCS) form of a JSON document.
//
// The top level must be an object or array (a Memvoy decision). It rejects
// what JCS would silently change: duplicate object keys, lone
// surrogates, invalid UTF-8, and any number whose value is outside
// ±(2^53-1), integer or not, however it is spelled (design §5.13). Every
// output therefore canonicalizes to itself.
func Canonicalize(doc []byte) ([]byte, error) {
	if err := checkJSON(doc); err != nil {
		return nil, err
	}
	out, err := jcs.Transform(doc)
	if err != nil {
		return nil, ErrInvalidJSON
	}
	return out, nil
}

// CanonicalizeValue marshals v with encoding/json and canonicalizes the result.
func CanonicalizeValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("ledger canonicalize: %w", err)
	}
	return Canonicalize(raw)
}

// IsCanonical reports whether stored bytes are exactly their own JCS form.
func IsCanonical(b []byte) bool {
	c, err := Canonicalize(b)
	return err == nil && bytes.Equal(c, b)
}

// Canonical-JSON failures. Messages never include document content.
var (
	ErrInvalidJSON    = errors.New("ledger: invalid JSON")
	ErrDuplicateKey   = errors.New("ledger: duplicate object key")
	ErrNumberRange    = errors.New("ledger: number outside ±(2^53-1)")
	ErrTrailingData   = errors.New("ledger: trailing data after JSON value")
	ErrTopLevel       = errors.New("ledger: top level must be an object or array")
	errUnexpectedType = errors.New("ledger: unexpected JSON token")
)

// checkJSON walks the document once, rejecting a top level that is not an
// object or array, duplicate keys, out-of-range numbers and trailing data.
func checkJSON(doc []byte) error {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if t := bytes.TrimLeft(doc, " \t\r\n"); len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return ErrTopLevel
	}
	if err := walk(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrTrailingData
	}
	return nil
}

func walk(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return ErrInvalidJSON
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := map[string]struct{}{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return ErrInvalidJSON
				}
				key, ok := k.(string)
				if !ok {
					return errUnexpectedType
				}
				if _, dup := seen[key]; dup {
					return ErrDuplicateKey
				}
				seen[key] = struct{}{}
				if err := walk(dec); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(dec); err != nil {
					return err
				}
			}
		default:
			return errUnexpectedType
		}
		if _, err := dec.Token(); err != nil { // closing delimiter
			return ErrInvalidJSON
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil || math.Abs(f) > MaxSafeInteger {
			return ErrNumberRange
		}
	}
	return nil
}
