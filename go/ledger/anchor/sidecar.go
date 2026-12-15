package anchor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/memvoy/memvoy/go/ledger"
	"golang.org/x/mod/sumdb/note"
)

// Sidecar and key file failures.
var (
	// ErrRange: a .range sidecar is malformed, not canonical, or does not
	// fold to its signed checkpoint.
	ErrRange = errors.New("anchor: invalid range sidecar")
	// ErrKeyFile: a keys/<name>.pub object is malformed or names another key.
	ErrKeyFile = errors.New("anchor: invalid public key object")
)

// MarshalRange renders a checkpoint's compact range as its .range sidecar:
// the JCS object {"hashes":["<hex>",…],"tree_size":N}, largest subtree
// first. It is unsigned; ParseRange ties it to the signed root.
func MarshalRange(cr ledger.CompactRange) []byte {
	b := []byte(`{"hashes":[`)
	for i, h := range cr.Hashes() {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = hex.AppendEncode(b, h[:])
		b = append(b, '"')
	}
	b = append(b, `],"tree_size":`...)
	b = strconv.AppendUint(b, cr.Size(), 10)
	return append(b, '}')
}

// ParseRange reads a .range sidecar for the signed checkpoint cp (opened
// with ledger.OpenCheckpoint). The bytes must be exactly MarshalRange's
// output, tree_size must equal cp.Size, there must be popcount(tree_size)
// hashes, and they must fold to cp.Root. Only then is the range usable as
// verify's starting state, so a forged sidecar is rejected here.
func ParseRange(b []byte, cp ledger.Checkpoint) (ledger.CompactRange, error) {
	var w struct {
		Hashes   []string `json:"hashes"`
		TreeSize *uint64  `json:"tree_size"`
	}
	if err := json.Unmarshal(b, &w); err != nil || w.TreeSize == nil || w.Hashes == nil {
		return ledger.CompactRange{}, ErrRange
	}
	if *w.TreeSize != cp.Size || *w.TreeSize > ledger.MaxSafeInteger {
		return ledger.CompactRange{}, ErrRange
	}
	hashes := make([]ledger.Hash, len(w.Hashes))
	for i, s := range w.Hashes {
		raw, err := hex.DecodeString(s)
		if err != nil || len(raw) != len(ledger.Hash{}) || strings.ToLower(s) != s {
			return ledger.CompactRange{}, ErrRange
		}
		hashes[i] = ledger.Hash(raw)
	}
	cr, err := ledger.NewCompactRange(*w.TreeSize, hashes)
	if err != nil {
		return ledger.CompactRange{}, ErrRange
	}
	// Exact bytes: rules out duplicate or extra keys, whitespace and other
	// spellings, so each checkpoint has one sidecar.
	if !bytes.Equal(MarshalRange(cr), b) || cr.Root() != cp.Root {
		return ledger.CompactRange{}, ErrRange
	}
	return cr, nil
}

// MarshalKey renders a keys/<name>.pub object: the C2SP signed-note
// verifier key (name+keyid+base64(0x01‖pub)) and a newline.
func MarshalKey(name string, pub ed25519.PublicKey) ([]byte, error) {
	if !ledger.ValidKeyName(name) {
		return nil, ErrKeyFile
	}
	vkey, err := note.NewEd25519VerifierKey(name, pub)
	if err != nil {
		return nil, ErrKeyFile
	}
	return []byte(vkey + "\n"), nil
}

// ParseKey reads a keys/<name>.pub object. The bytes must be exactly
// MarshalKey(name, pub) for the key name in the object's name, so the key
// id and the name inside cannot disagree with the file name.
func ParseKey(b []byte, name string) (ed25519.PublicKey, error) {
	vkey, ok := bytes.CutSuffix(b, []byte("\n"))
	if !ok {
		return nil, ErrKeyFile
	}
	parts := strings.SplitN(string(vkey), "+", 3)
	if len(parts) != 3 || parts[0] != name {
		return nil, ErrKeyFile
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(raw) != 1+ed25519.PublicKeySize || raw[0] != 0x01 {
		return nil, ErrKeyFile
	}
	pub := ed25519.PublicKey(raw[1:])
	want, err := MarshalKey(name, pub)
	if err != nil || !bytes.Equal(want, b) {
		return nil, ErrKeyFile
	}
	return pub, nil
}
