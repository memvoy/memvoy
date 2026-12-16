// Package upcast converts wire events from the previous schema version to
// the current one before the sequencer canonicalizes and ledgers them
// (design §5.14 rule 3, specs/m02-ledger-formats.md §2).
//
// Upcasters are pure functions keyed by (kind, from_version) and cover N-1
// only: the collector rejects anything older. The ledger stores the payload
// Upcast returns, while the entry keeps the batch's original
// schema_version, so a projector can tell which SDK version produced it.
// Default has no upcasters: every v1 payload is a valid v2 one (v2 only
// adds memory.read paging and makes a read result's content_hash
// optional, DECISIONS 2026-12-16), so v1 payloads pass through unchanged.
//
// Every upcaster in Default ships golden fixtures at the repo root:
// testdata/upcast/<kind>/v<from>/<name>.before.json and <name>.after.json.
// The tests require at least one pair per upcaster, run it on before,
// compare the canonical result with after, and validate before and after
// against schemas/v<from> and schemas/v<current>.
package upcast

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/memvoy/memvoy/go/ledger"
)

// CurrentSchemaVersion is the wire schema version this build writes (N).
const CurrentSchemaVersion = 2

// Upcast failures.
var (
	// ErrUnsupportedVersion: the version is neither N nor N-1 (the
	// collector answers unsupported_schema_version, design §5.14 rule 1).
	ErrUnsupportedVersion = errors.New("upcast: unsupported schema version")
	// ErrUpcastFailed: an upcaster returned an error or an invalid payload.
	ErrUpcastFailed = errors.New("upcast: upcaster failed")
	// ErrRegistry: the upcaster set is invalid (programmer error at startup).
	ErrRegistry = errors.New("upcast: invalid upcaster registry")
)

// Func converts one N-1 payload (a JSON object) to its version N form. It
// must be pure: no I/O, no clock, no randomness. It returns a JSON object
// with "kind" unchanged; Upcast returns its canonical form. Its errors
// never reach callers as text, so they cannot leak payload values.
type Func func(payload []byte) ([]byte, error)

// Key names one upcaster: payloads of Kind at schema version From.
type Key struct {
	Kind string
	From int
}

// Upcaster is one registered conversion.
type Upcaster struct {
	Key
	Fn Func
}

// Registry holds the upcasters for one current schema version. It is
// immutable after New, so it is safe for concurrent use.
type Registry struct {
	current int
	byKey   map[Key]Func
}

// New returns a registry for schema version current. Every upcaster must
// convert from current-1, and each (kind, from) may appear once.
func New(current int, ups ...Upcaster) (*Registry, error) {
	if current < 1 {
		return nil, fmt.Errorf("%w: current version must be at least 1", ErrRegistry)
	}
	r := &Registry{current: current, byKey: make(map[Key]Func, len(ups))}
	for _, u := range ups {
		switch {
		case u.Kind == "" || u.Fn == nil:
			return nil, fmt.Errorf("%w: upcaster needs a kind and a function", ErrRegistry)
		case u.From != current-1 || u.From < 1:
			return nil, fmt.Errorf("%w: %s converts from v%d, only v%d is allowed (N-1)", ErrRegistry, u.Kind, u.From, current-1)
		}
		if _, dup := r.byKey[u.Key]; dup {
			return nil, fmt.Errorf("%w: duplicate upcaster for %s v%d", ErrRegistry, u.Kind, u.From)
		}
		r.byKey[u.Key] = u.Fn
	}
	return r, nil
}

// Default is the registry this build uses. It has no upcasters: v1
// payloads are valid v2 payloads as they are.
func Default() *Registry {
	return &Registry{current: CurrentSchemaVersion, byKey: map[Key]Func{}}
}

// Current returns the schema version payloads are converted to.
func (r *Registry) Current() int { return r.current }

// Accepts reports whether a batch at version is accepted (N or N-1).
func (r *Registry) Accepts(version int) bool {
	return version == r.current || (version == r.current-1 && version >= 1)
}

// Keys returns the registered (kind, from) pairs, sorted.
func (r *Registry) Keys() []Key {
	keys := make([]Key, 0, len(r.byKey))
	for k := range r.byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Kind != keys[j].Kind {
			return keys[i].Kind < keys[j].Kind
		}
		return keys[i].From < keys[j].From
	})
	return keys
}

// Upcast returns payload in its current-version form. A payload already at
// the current version, or of a kind with no upcaster, is returned unchanged
// (the same bytes); an upcaster's output is returned canonicalized. The caller ledgers the result with schema_version set
// to version, the batch's original, never to Current.
func (r *Registry) Upcast(kind string, version int, payload []byte) ([]byte, error) {
	if !r.Accepts(version) {
		return nil, ErrUnsupportedVersion
	}
	fn, ok := r.byKey[Key{Kind: kind, From: version}]
	if version == r.current || !ok {
		return payload, nil
	}
	out, err := fn(payload)
	if err != nil {
		return nil, &upcastError{kind: kind, from: version, err: err}
	}
	// CONVENTIONS G10: canonicalize, then check the exact, case-sensitive
	// key. Canonicalize rejects duplicate keys and invalid UTF-8.
	canon, err := ledger.Canonicalize(out)
	if err != nil {
		return nil, &upcastError{kind: kind, from: version, err: errBadOutput}
	}
	var m map[string]json.RawMessage
	var gotKind string
	if json.Unmarshal(canon, &m) != nil || m["kind"] == nil ||
		json.Unmarshal(m["kind"], &gotKind) != nil || gotKind != kind {
		return nil, &upcastError{kind: kind, from: version, err: errBadOutput}
	}
	return canon, nil
}

var errBadOutput = errors.New("upcast: output is not a JSON object with the same kind")

// upcastError names the upcaster that failed but never prints the
// upcaster's own error, which might quote payload values (CONVENTIONS T4).
// errors.Is still reaches it.
type upcastError struct {
	kind string
	from int
	err  error
}

func (e *upcastError) Error() string {
	return "upcast: upcaster for " + e.kind + " v" + strconv.Itoa(e.from) + " failed"
}

func (e *upcastError) Unwrap() []error { return []error{ErrUpcastFailed, e.err} }
