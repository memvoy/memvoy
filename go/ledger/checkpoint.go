package ledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// CheckpointTimeLayout is the `time` extension line format (RFC 3339, seconds, UTC).
const CheckpointTimeLayout = "2006-01-02T15:04:05Z"

// Checkpoint is a C2SP tlog-checkpoint body with Memvoy's extension lines
// (design §7.5, PC-11):
//
//	<origin>
//	<tree size>
//	<base64 RFC 6962 root>
//	chain <hex entry_hash of seq size-1>
//	time <RFC 3339>
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   Hash
	Chain  Hash
	Time   time.Time
}

// Body renders the note text that is signed.
func (c Checkpoint) Body() (string, error) {
	if c.Origin == "" || strings.ContainsAny(c.Origin, "\n\r") || strings.TrimSpace(c.Origin) != c.Origin {
		return "", errors.New("ledger: invalid checkpoint origin")
	}
	if c.Size > MaxSafeInteger {
		return "", errors.New("ledger: checkpoint size out of range")
	}
	return fmt.Sprintf("%s\n%d\n%s\nchain %s\ntime %s\n",
		c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root[:]), c.Chain, c.Time.UTC().Format(CheckpointTimeLayout)), nil
}

// Checkpoint failures. Messages never include note content.
var (
	ErrCheckpointMalformed = errors.New("ledger: malformed checkpoint")
	ErrCheckpointOrigin    = errors.New("ledger: checkpoint is for another log (origin mismatch)")
)

// ParseCheckpoint parses a body produced by Body. Unknown extension lines are
// rejected (version 1 has exactly two), and the body must be exactly what
// Body renders for the parsed values, so each checkpoint has one spelling.
func ParseCheckpoint(body string) (Checkpoint, error) {
	c, err := parseCheckpoint(body)
	if err != nil {
		return Checkpoint{}, err
	}
	if again, err := c.Body(); err != nil || again != body {
		return Checkpoint{}, ErrCheckpointMalformed
	}
	return c, nil
}

func parseCheckpoint(body string) (Checkpoint, error) {
	var c Checkpoint
	bad := func(what string) (Checkpoint, error) {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrCheckpointMalformed, what)
	}
	if !strings.HasSuffix(body, "\n") {
		return bad("missing final newline")
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) != 5 {
		return bad("line count")
	}
	c.Origin = lines[0]
	if c.Origin == "" {
		return bad("origin")
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return bad("size")
	}
	c.Size = size
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(root) != 32 {
		return bad("root")
	}
	copy(c.Root[:], root)
	h, ok := strings.CutPrefix(lines[3], "chain ")
	if !ok {
		return bad("chain line")
	}
	if c.Chain, err = ParseHash(h); err != nil {
		return bad("chain hash")
	}
	ts, ok := strings.CutPrefix(lines[4], "time ")
	if !ok {
		return bad("time line")
	}
	if c.Time, err = time.Parse(CheckpointTimeLayout, ts); err != nil {
		return bad("time")
	}
	return c, nil
}

// KeyID is the C2SP signed-note key id for an Ed25519 key:
// first 4 bytes of SHA-256(name || "\n" || 0x01 || public key).
func KeyID(name string, pub ed25519.PublicKey) [4]byte {
	d := sha256.New()
	d.Write([]byte(name))
	d.Write([]byte{'\n', 0x01})
	d.Write(pub)
	var id [4]byte
	copy(id[:], d.Sum(nil))
	return id
}

// NewSigner returns a signed-note signer for an Ed25519 seed. The key name
// is the one printed on checkpoints, e.g. "memvoy-ledger-202612".
func NewSigner(name string, seed []byte) (note.Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("ledger: Ed25519 seed must be 32 bytes")
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	id := KeyID(name, pub)
	skey := fmt.Sprintf("PRIVATE+KEY+%s+%s+%s", name, hex.EncodeToString(id[:]),
		base64.StdEncoding.EncodeToString(append([]byte{0x01}, seed...)))
	return note.NewSigner(skey)
}

// NewVerifier returns a signed-note verifier for a public key.
func NewVerifier(name string, pub ed25519.PublicKey) (note.Verifier, error) {
	vkey, err := note.NewEd25519VerifierKey(name, pub)
	if err != nil {
		return nil, err
	}
	return note.NewVerifier(vkey)
}

// SignCheckpoint renders and signs a checkpoint as a C2SP signed note.
func SignCheckpoint(c Checkpoint, signer note.Signer) ([]byte, error) {
	body, err := c.Body()
	if err != nil {
		return nil, err
	}
	return note.Sign(&note.Note{Text: body}, signer)
}

// OpenCheckpoint verifies a signed checkpoint against trusted keys, parses it
// and requires its origin line to be wantOrigin (the log this verifier is
// checking). It fails unless at least one trusted key signed it.
func OpenCheckpoint(msg []byte, trusted note.Verifiers, wantOrigin string) (Checkpoint, *note.Note, error) {
	n, err := note.Open(msg, trusted)
	if err != nil {
		return Checkpoint{}, nil, fmt.Errorf("ledger checkpoint signature: %w", err)
	}
	c, err := ParseCheckpoint(n.Text)
	if err != nil {
		return Checkpoint{}, nil, err
	}
	if c.Origin != wantOrigin {
		return Checkpoint{}, nil, ErrCheckpointOrigin
	}
	return c, n, nil
}
