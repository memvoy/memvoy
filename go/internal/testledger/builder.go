package testledger

import (
	"bytes"
	"crypto/ed25519"
	"time"

	"github.com/memvoy/memvoy/go/ledger"
	"golang.org/x/mod/sumdb/note"
)

// Key is a test-only checkpoint signing key.
type Key struct {
	Name        string
	Signer      note.Signer
	VerifierKey string
}

// NewKey derives a test-only key from one seed byte.
func NewKey(name string, seed byte) (Key, error) {
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	signer, err := ledger.NewSigner(name, s)
	if err != nil {
		return Key{}, err
	}
	vkey, err := note.NewEd25519VerifierKey(name, ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey))
	if err != nil {
		return Key{}, err
	}
	return Key{Name: name, Signer: signer, VerifierKey: vkey}, nil
}

// Verifiers returns note verifiers for keys.
func Verifiers(keys ...Key) (note.Verifiers, error) {
	var vs []note.Verifier
	for _, k := range keys {
		v, err := note.NewVerifier(k.VerifierKey)
		if err != nil {
			return nil, err
		}
		vs = append(vs, v)
	}
	return note.VerifierList(vs...), nil
}

// Builder appends chosen entries one at a time, for scenario tests (key
// rotations, restores, starts from a checkpoint).
type Builder struct {
	head   *ledger.Head
	export []byte
	starts []int
	salts  *seededReader
	clock  time.Time
}

// NewBuilder starts an empty ledger for Tenant.
func NewBuilder() *Builder {
	return &Builder{head: ledger.NewHead(Tenant), salts: &seededReader{state: 11},
		clock: time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)}
}

// Add appends an entry with payload doc; each entry is 1 ms after the last.
func (b *Builder) Add(kind, doc string) error {
	p, err := ledger.NewPayload([]byte(doc), b.salts)
	if err != nil {
		return err
	}
	return b.add(kind, p)
}

// AddRaw appends an entry whose payload bytes are stored as given, without
// canonicalizing: the hashes are valid, so only the canonical-form check
// can catch it.
func (b *Builder) AddRaw(kind string, raw []byte) error {
	salt := make([]byte, ledger.SaltSize)
	if _, err := b.salts.Read(salt); err != nil {
		return err
	}
	return b.add(kind, ledger.Payload{Salt: salt, Bytes: raw})
}

func (b *Builder) add(kind string, p ledger.Payload) error {
	i := int(b.head.NextSeq)
	e, h, err := b.head.Append(kind, b.clock, refsFor(i), 1, p)
	if err != nil {
		return err
	}
	b.clock = b.clock.Add(time.Millisecond)
	line, err := ledger.MarshalExportLine(ledger.ExportLine{Entry: e, EntryHash: h, Payload: &p})
	if err != nil {
		return err
	}
	b.starts = append(b.starts, len(b.export))
	b.export = append(append(b.export, line...), '\n')
	return nil
}

// Fill appends n ordinary entries whose payloads contain Canary.
func (b *Builder) Fill(n int) error {
	for range n {
		i := int(b.head.NextSeq)
		kind := kinds[i%len(kinds)]
		if err := b.Add(kind, payloadDoc(kind, i, Canary)); err != nil {
			return err
		}
	}
	return nil
}

// SetClock sets the time of the next entry.
func (b *Builder) SetClock(t time.Time) { b.clock = t }

// Clock returns the time of the next entry.
func (b *Builder) Clock() time.Time { return b.clock }

// Size is the number of entries.
func (b *Builder) Size() uint64 { return b.head.NextSeq }

// Hash is the head entry hash (zero when empty).
func (b *Builder) Hash() ledger.Hash { return b.head.Hash }

// Export returns a copy of the canonical lines.
func (b *Builder) Export() []byte { return append([]byte{}, b.export...) }

// Lines returns the export lines from seq first up to (not including) end.
func (b *Builder) Lines(first, end int) []byte {
	stop := len(b.export)
	if end < len(b.starts) {
		stop = b.starts[end]
	}
	return append([]byte{}, b.export[b.starts[first]:stop]...)
}

// Sign returns a checkpoint of the current tree signed by k, timed at.
func (b *Builder) Sign(k Key, at time.Time) ([]byte, error) {
	cp := ledger.Checkpoint{Origin: Origin, Size: b.head.NextSeq, Root: b.head.Range.Root(), Chain: b.head.Hash, Time: at.Truncate(time.Second)}
	return ledger.SignCheckpoint(cp, k.Signer)
}

// Range returns the compact range of the current tree (for a .range
// sidecar, anchor.MarshalRange; testledger cannot import anchor, whose
// tests use it).
func (b *Builder) Range() ledger.CompactRange { return b.head.Clone().Range }

// Clone returns an independent copy, to grow two histories from one prefix.
func (b *Builder) Clone() *Builder {
	s := *b.salts
	return &Builder{head: b.head.Clone(), export: b.Export(), starts: append([]int{}, b.starts...), salts: &s, clock: b.clock}
}
