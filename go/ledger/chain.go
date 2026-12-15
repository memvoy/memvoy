package ledger

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"
)

// Payload is the salted, canonical body of an entry (design §7.2-7.3).
// After redaction both fields are nil and only the hash remains in the entry.
type Payload struct {
	Salt  []byte
	Bytes []byte
}

// Hash returns SHA-256(0x02 || salt || payload).
func (p Payload) Hash() Hash { return PayloadHash(p.Salt, p.Bytes) }

// Check reports whether the stored payload still matches hash and is canonical.
func (p Payload) Check(want Hash) error {
	if p.Salt == nil && p.Bytes == nil {
		return ErrPayloadRedacted
	}
	if len(p.Salt) != SaltSize {
		return ErrSaltInvalid
	}
	if p.Hash() != want {
		return ErrPayloadChanged
	}
	if !IsCanonical(p.Bytes) {
		return ErrNotCanonical
	}
	return nil
}

// Payload check failures.
var (
	// ErrPayloadChanged means the stored payload no longer matches payload_hash.
	ErrPayloadChanged = errors.New("ledger: payload changed (stored payload hash mismatch)")
	// ErrPayloadRedacted means salt and payload were both removed (§7.4); not tampering by itself.
	ErrPayloadRedacted = errors.New("ledger: payload redacted")
	// ErrSaltInvalid means the salt is missing or not 32 bytes while a payload is present.
	ErrSaltInvalid = errors.New("ledger: salt must be 32 bytes")
)

// NewPayload canonicalizes a JSON document and draws a fresh salt from r
// (crypto/rand when r is nil).
func NewPayload(doc []byte, r io.Reader) (Payload, error) {
	c, err := Canonicalize(doc)
	if err != nil {
		return Payload{}, err
	}
	if r == nil {
		r = rand.Reader
	}
	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(r, salt); err != nil {
		return Payload{}, fmt.Errorf("ledger: salt: %w", err)
	}
	return Payload{Salt: salt, Bytes: c}, nil
}

// Head is the state needed to append: next seq, head hash and the Merkle
// compact range (the ledger_head row, design §6.3).
type Head struct {
	Tenant  string
	NextSeq uint64
	Hash    Hash
	Range   CompactRange
}

// NewHead starts an empty chain for a tenant.
func NewHead(tenant string) *Head { return &Head{Tenant: tenant} }

// Append builds the next entry for payload p, links it to the head and
// advances the head. Nothing is written anywhere: the caller persists the
// entry, hash and payload in one transaction, then keeps the new head.
func (h *Head) Append(kind string, at time.Time, refs []string, schemaVersion int, p Payload) (Entry, Hash, error) {
	e := Entry{
		Alg:           AlgSHA256,
		At:            FormatAt(at),
		Kind:          kind,
		PayloadHash:   p.Hash(),
		PrevHash:      h.Hash,
		Refs:          SortRefs(refs),
		SchemaVersion: schemaVersion,
		Seq:           h.NextSeq,
		Tenant:        h.Tenant,
		V:             EntryVersion,
	}
	eh, err := e.Hash()
	if err != nil {
		return Entry{}, Hash{}, err
	}
	h.Range.Append(eh)
	h.Hash = eh
	h.NextSeq++
	return e, eh, nil
}

// Link checks one step of the chain: e follows prev at the expected seq and
// its stored hash matches its contents. Errors are the §7.8 failure kinds.
func Link(prev Hash, expectedSeq uint64, e *Entry, stored Hash) error {
	if e.Seq != expectedSeq {
		return fmt.Errorf("%w: seq=%d, expected %d", ErrMissingEntry, e.Seq, expectedSeq)
	}
	if e.PrevHash != prev {
		return ErrChainBroken
	}
	h, err := e.Hash()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEntryChanged, err)
	}
	if h != stored {
		return ErrEntryChanged
	}
	return nil
}

// Chain verification failures (design §7.8 wording).
var (
	ErrMissingEntry = errors.New("ledger: missing or extra entry")
	ErrChainBroken  = errors.New("ledger: chain broken")
	ErrEntryChanged = errors.New("ledger: entry changed")
)
