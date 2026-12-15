package ledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"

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
	if !ValidKeyName(name) {
		return nil, errors.New("ledger: invalid key name")
	}
	return &fileSigner{name: name, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// ErrSignerKey: a checkpoint key file is not a valid signed-note Ed25519
// private key. The message never includes the key material.
var ErrSignerKey = errors.New("ledger: invalid checkpoint signer key")

// ParseSignerKey returns a Signer for a checkpoint key file's contents: a
// signed-note private key as written by note.GenerateKey
// ("PRIVATE+KEY+<name>+<keyid>+<base64(0x01‖seed)>"), Ed25519 only.
// Surrounding white space (a trailing newline) is ignored. The key id must
// match the name and key, and the name must pass ValidKeyName. Every failure
// is ErrSignerKey, so the key file never reaches a log.
func ParseSignerKey(skey string) (Signer, error) {
	skey = strings.TrimSpace(skey)
	// note.NewSigner checks the format, the algorithm and the key id.
	if _, err := note.NewSigner(skey); err != nil {
		return nil, ErrSignerKey
	}
	parts := strings.SplitN(skey, "+", 5)
	if len(parts) != 5 || parts[0] != "PRIVATE" || parts[1] != "KEY" {
		return nil, ErrSignerKey
	}
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != 0x01 {
		return nil, ErrSignerKey
	}
	s, err := NewFileSigner(parts[2], raw[1:])
	clear(raw)
	if err != nil {
		return nil, ErrSignerKey
	}
	return s, nil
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
// signed note. trustedVKey is the checkpoint verifier key from
// config/trust.json (name+keyid+base64(0x01‖pub)), never one built from s:
// s must hold exactly that key name and public key (ErrSignerKeyMismatch
// otherwise), because a C2SP verifier pins both. The signature is checked
// against the trusted key, and the finished note is opened with the trusted
// verifier and c.Origin before it is returned. The result is byte-identical
// to SignCheckpoint with the same key.
func SignCheckpointWith(ctx context.Context, c Checkpoint, s Signer, trustedVKey string) ([]byte, error) {
	body, err := c.Body()
	if err != nil {
		return nil, err
	}
	v, trustedPub, err := parseVerifierKey(trustedVKey)
	if err != nil {
		return nil, err
	}
	pub := s.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key is %d bytes, want %d", ErrSignerFailed, len(pub), ed25519.PublicKeySize)
	}
	if s.KeyName() != v.Name() || !bytes.Equal(pub, trustedPub) {
		return nil, ErrSignerKeyMismatch
	}
	ns := &noteSigner{ctx: ctx, s: s, name: v.Name(), pub: trustedPub}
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

// ErrTrustedKey: the trusted verifier key is not a valid C2SP Ed25519 key.
var ErrTrustedKey = errors.New("ledger: invalid trusted verifier key")

// parseVerifierKey parses a C2SP Ed25519 verifier key and returns its
// verifier and raw public key. note.NewVerifier checks the name and key id.
func parseVerifierKey(vkey string) (note.Verifier, ed25519.PublicKey, error) {
	v, err := note.NewVerifier(vkey)
	if err != nil {
		return nil, nil, ErrTrustedKey
	}
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 {
		return nil, nil, ErrTrustedKey
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != 1+ed25519.PublicKeySize || raw[0] != 0x01 {
		return nil, nil, ErrTrustedKey
	}
	return v, ed25519.PublicKey(raw[1:]), nil
}

var (
	reInstall = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	// reKeyName: the signed-note key name rules (printable ASCII, no space,
	// no '+'), plus no '/' or '\' so a name is one anchor path segment
	// (keys/<name>.pub), and at most 128 bytes.
	reKeyName = regexp.MustCompile(`^[\x21-\x2A\x2C-\x2E\x30-\x5B\x5D-\x7E]{1,128}$`)
)

// ValidKeyName reports whether name may name a checkpoint key. The signer
// and the anchor layout both use this one rule.
func ValidKeyName(name string) bool { return reKeyName.MatchString(name) }

// Origin returns the checkpoint origin line for a log (design §7.5):
// memvoy.local/<install ULID>/<tenant UUID>. Signer and verifier both build
// it here, so they always name the same log.
func Origin(install, tenant string) (string, error) {
	if !reInstall.MatchString(install) || !reTenant.MatchString(tenant) {
		return "", ErrOrigin
	}
	return "memvoy.local/" + install + "/" + tenant, nil
}
