package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Domain-separation prefixes (design §7.2): one kind of hash can never be
// passed off as another.
const (
	prefixLeaf    = 0x00 // entry hashes = RFC 6962 leaves
	prefixNode    = 0x01 // RFC 6962 interior nodes
	prefixPayload = 0x02 // salted payload hashes
)

// SaltSize is the length of a payload salt in bytes.
const SaltSize = 32

// Hash is a SHA-256 digest.
type Hash [32]byte

// ZeroHash is the prev_hash of seq 0.
var ZeroHash Hash

// String returns the lowercase hex form used in entry objects.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// ParseHash parses 64 lowercase hex characters.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if len(s) != 64 || !isLowerHex(s) {
		return h, fmt.Errorf("ledger: hash must be 64 lowercase hex characters")
	}
	_, err := hex.Decode(h[:], []byte(s))
	return h, err
}

// MarshalJSON writes the hash as a hex string.
func (h Hash) MarshalJSON() ([]byte, error) { return json.Marshal(h.String()) }

// UnmarshalJSON reads a 64-character lowercase hex string.
func (h *Hash) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseHash(s)
	if err != nil {
		return err
	}
	*h = v
	return nil
}

func isLowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func sum(prefix byte, parts ...[]byte) Hash {
	d := sha256.New()
	d.Write([]byte{prefix})
	for _, p := range parts {
		d.Write(p)
	}
	var h Hash
	d.Sum(h[:0])
	return h
}

// PayloadHash = SHA-256(0x02 || salt || payload) over canonical payload bytes.
func PayloadHash(salt, payload []byte) Hash { return sum(prefixPayload, salt, payload) }

// LeafHash = SHA-256(0x00 || data), the RFC 6962 leaf hash.
func LeafHash(data []byte) Hash { return sum(prefixLeaf, data) }

// NodeHash = SHA-256(0x01 || left || right), the RFC 6962 interior hash.
func NodeHash(left, right Hash) Hash { return sum(prefixNode, left[:], right[:]) }
