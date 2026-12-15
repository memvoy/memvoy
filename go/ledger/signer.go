package ledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"

	"golang.org/x/mod/sumdb/note"
)

// Signer produces the Ed25519 signature on a checkpoint. A key file
// (NewFileSigner) and, later, a KMS key implement it the same way; Sign may
// do I/O, so it takes a context (CONVENTIONS G4).
//
// KeyName and PublicKey must not do I/O: a KMS implementation fetches the
// public key once at construction, caches it, and fails construction if it
// cannot. SignCheckpointWith never trusts PublicKey on its own; it only
// checks that it equals the trusted key the caller passes in.
type Signer interface {
	// KeyName is the name printed on the signature line, e.g. "memvoy-ledger-202612".
	KeyName() string
	// PublicKey is the cached key that verifies Sign's output.
	PublicKey() ed25519.PublicKey
	// Sign returns a 64-byte Ed25519 signature over msg.
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

// Checkpoint signing failures.
var (
	ErrSignerFailed     = errors.New("ledger: checkpoint signer failed")
	ErrSignatureInvalid = errors.New("ledger: signer returned a signature that does not verify")
	// ErrSignerKeyMismatch: the signer's key is not the trusted checkpoint key.
	ErrSignerKeyMismatch = errors.New("ledger: signer key is not the trusted checkpoint key")
	ErrOrigin            = errors.New("ledger: invalid checkpoint origin ids")
)

type fileSigner struct {
	name string
	priv ed25519.PrivateKey
}

// NewFileSigner returns a Signer for an Ed25519 seed held in memory (the
// key file written by memvoy init, design §7.9).
func NewFileSigner(name string, seed []byte) (Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("ledger: Ed25519 seed must be 32 bytes")
	}
	if !reKeyName.MatchString(name) {
		return nil, errors.New("ledger: key name must be non-empty with no spaces or '+'")
	}
	return &fileSigner{name: name, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

func (s *fileSigner) KeyName() string              { return s.name }
func (s *fileSigner) PublicKey() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }
func (s *fileSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ed25519.Sign(s.priv, msg), nil
}

// noteSigner adapts a Signer to x/mod/sumdb/note for one signing call.
// name and pub are fixed before signing; pub is the trusted key.
type noteSigner struct {
	ctx  context.Context
	s    Signer
	name string
	pub  ed25519.PublicKey
	err  error
}

func (n *noteSigner) Name() string { return n.name }
func (n *noteSigner) KeyHash() uint32 {
	id := KeyID(n.name, n.pub)
	return binary.BigEndian.Uint32(id[:])
}
func (n *noteSigner) Sign(msg []byte) ([]byte, error) {
	sig, err := n.s.Sign(n.ctx, msg)
	if err != nil {
		n.err = err
		return nil, err
	}
	// Check every signature before it leaves: a faulty or misconfigured
	// remote signer must not produce checkpoints that verify against nothing.
	if !ed25519.Verify(n.pub, msg, sig) {
		n.err = ErrSignatureInvalid
		return nil, ErrSignatureInvalid
	}
	return sig, nil
}

// SignCheckpointWith renders a checkpoint and signs it with s as a C2SP
// signed note. trusted is the checkpoint key from config/trust.json, never
// a key read from s: s must hold exactly that key (ErrSignerKeyMismatch
// otherwise), its signature is checked against trusted, and the finished
// note is opened with trusted and c.Origin before it is returned. The result
// is byte-identical to SignCheckpoint with the same key.
func SignCheckpointWith(ctx context.Context, c Checkpoint, s Signer, trusted ed25519.PublicKey) ([]byte, error) {
	body, err := c.Body()
	if err != nil {
		return nil, err
	}
	name := s.KeyName()
	pub := s.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key is %d bytes, want %d", ErrSignerFailed, len(pub), ed25519.PublicKeySize)
	}
	if !bytes.Equal(pub, trusted) {
		return nil, ErrSignerKeyMismatch
	}
	pub = bytes.Clone(trusted)
	v, err := NewVerifier(name, pub)
	if err != nil {
		return nil, fmt.Errorf("%w: key name: %w", ErrSignerFailed, err)
	}
	ns := &noteSigner{ctx: ctx, s: s, name: name, pub: pub}
	msg, err := note.Sign(&note.Note{Text: body}, ns)
	switch {
	case errors.Is(ns.err, ErrSignatureInvalid):
		return nil, ErrSignatureInvalid
	case ns.err != nil:
		return nil, fmt.Errorf("%w: %w", ErrSignerFailed, ns.err)
	case err != nil:
		return nil, fmt.Errorf("ledger sign checkpoint: %w", err)
	}
	// Open the note exactly as a verifier will, so nothing leaves that the
	// trusted key and origin would not accept.
	if _, n, err := OpenCheckpoint(msg, note.VerifierList(v), c.Origin); err != nil || n.Text != body {
		return nil, ErrSignatureInvalid
	}
	return msg, nil
}

var (
	reInstall = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	// reKeyName follows the signed-note key name rules: printable, no spaces, no '+'.
	reKeyName = regexp.MustCompile(`^[\x21-\x2A\x2C-\x7E]+$`)
)

// Origin returns the checkpoint origin line for a log (design §7.5):
// memvoy.local/<install ULID>/<tenant UUID>. Signer and verifier both build
// it here, so they always name the same log.
func Origin(install, tenant string) (string, error) {
	if !reInstall.MatchString(install) || !reTenant.MatchString(tenant) {
		return "", ErrOrigin
	}
	return "memvoy.local/" + install + "/" + tenant, nil
}
