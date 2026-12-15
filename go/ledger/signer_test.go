package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

func TestFileSignerMatchesVectors(t *testing.T) {
	var v struct {
		Key struct {
			Name        string
			SeedHex     string `json:"seed_hex"`
			VerifierKey string `json:"verifier_key"`
		}
		Checkpoints []struct{ Body, Note string }
	}
	loadVectors(t, "note", &v)
	seed, err := hex.DecodeString(v.Key.SeedHex)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewFileSigner(v.Key.Name, seed)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Checkpoints {
		cp, err := ParseCheckpoint(c.Body)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SignCheckpointWith(context.Background(), cp, s, v.Key.VerifierKey)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.Note {
			t.Fatalf("size %d: note differs from vector", cp.Size)
		}
	}
}

type fakeSigner struct {
	name string
	pub  ed25519.PublicKey
	sign func(context.Context, []byte) ([]byte, error)
}

func (f fakeSigner) KeyName() string                                    { return f.name }
func (f fakeSigner) PublicKey() ed25519.PublicKey                       { return f.pub }
func (f fakeSigner) Sign(ctx context.Context, m []byte) ([]byte, error) { return f.sign(ctx, m) }

func TestSignCheckpointWithFailures(t *testing.T) {
	cp := Checkpoint{Origin: "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/" + tenant, Size: 1, Time: t0}
	good, err := NewFileSigner("memvoy-ledger-test", make([]byte, 32)) // test-only key
	if err != nil {
		t.Fatal(err)
	}
	const name = "memvoy-ledger-test"
	pub := good.PublicKey()
	trusted, err := note.NewEd25519VerifierKey(name, pub)
	if err != nil {
		t.Fatal(err)
	}
	other := ed25519.NewKeyFromSeed(append(make([]byte, 31), 1))
	wrongSeed, err := NewFileSigner(name, append(make([]byte, 31), 1)) // test-only key
	if err != nil {
		t.Fatal(err)
	}
	// Right key, wrong name: a C2SP verifier pins both, so this must not sign.
	wrongName, err := NewFileSigner("memvoy-ledger-202701", make([]byte, 32)) // test-only key
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(trusted, "+")
	errKMS := errors.New("kms unavailable")
	signWith := func(k ed25519.PrivateKey) func(context.Context, []byte) ([]byte, error) {
		return func(_ context.Context, m []byte) ([]byte, error) { return ed25519.Sign(k, m), nil }
	}
	noCall := func(context.Context, []byte) ([]byte, error) {
		t.Error("Sign called")
		return nil, errKMS
	}
	tests := []struct {
		name    string
		s       Signer
		trusted string
		ctx     context.Context
		want    error
	}{
		{"signer error", fakeSigner{name, pub, func(context.Context, []byte) ([]byte, error) { return nil, errKMS }}, trusted, context.Background(), ErrSignerFailed},
		{"wrong key", fakeSigner{name, pub, signWith(other)}, trusted, context.Background(), ErrSignatureInvalid},
		{"garbage signature", fakeSigner{name, pub, func(context.Context, []byte) ([]byte, error) { return make([]byte, 64), nil }}, trusted, context.Background(), ErrSignatureInvalid},
		{"cancelled context", good, trusted, cancelled(), context.Canceled},
		// The signer is consistent with itself but holds a key the
		// installation does not trust: refused before Sign is called.
		{"wrong seed signer", fakeSigner{name, wrongSeed.PublicKey(), noCall}, trusted, context.Background(), ErrSignerKeyMismatch},
		{"wrong seed file signer", wrongSeed, trusted, context.Background(), ErrSignerKeyMismatch},
		{"right key wrong name", wrongName, trusted, context.Background(), ErrSignerKeyMismatch},
		{"right key wrong name fake", fakeSigner{"memvoy-ledger-202701", pub, noCall}, trusted, context.Background(), ErrSignerKeyMismatch},
		{"no trusted key", good, "", context.Background(), ErrTrustedKey},
		{"trusted key with wrong key id", good, parts[0] + "+00000000+" + parts[2], context.Background(), ErrTrustedKey},
		{"trusted raw public key", good, parts[2], context.Background(), ErrTrustedKey},
		{"short public key", fakeSigner{name, pub[:31], noCall}, trusted, context.Background(), ErrSignerFailed},
		{"nil public key", fakeSigner{name, nil, noCall}, trusted, context.Background(), ErrSignerFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := SignCheckpointWith(tt.ctx, cp, tt.s, tt.trusted)
			if !errors.Is(err, tt.want) || msg != nil {
				t.Fatalf("err = %v, msg = %q", err, msg)
			}
		})
	}
	if _, err := NewFileSigner("bad name+x", make([]byte, 32)); err == nil {
		t.Fatal("accepted a key name with '+'")
	}
	for _, name := range []string{"a/b", `a\b`, "a b", "", strings.Repeat("k", 129)} {
		if _, err := NewFileSigner(name, make([]byte, 32)); err == nil {
			t.Fatalf("accepted key name %q", name)
		}
	}
	if !ValidKeyName(strings.Repeat("k", 128)) || !ValidKeyName("memvoy-ledger-202612") {
		t.Fatal("rejected a valid key name")
	}
	if _, err := NewFileSigner("k", make([]byte, 16)); err == nil {
		t.Fatal("accepted a short seed")
	}
}

func cancelled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestOrigin(t *testing.T) {
	got, err := Origin("01JF2Q0H8ZK4M1T2W3X4Y5Z6A7", tenant)
	if err != nil || got != "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/"+tenant {
		t.Fatalf("Origin = %q, %v", got, err)
	}
	tests := []struct{ name, install, tenant string }{
		{"lowercase install", "01jf2q0h8zk4m1t2w3x4y5z6a7", tenant},
		{"install overflow", "81JF2Q0H8ZK4M1T2W3X4Y5Z6A7", tenant},
		{"install with slash", "01JF2Q0H8ZK4M1T2W3X4Y5/6A7", tenant},
		{"uppercase tenant", "01JF2Q0H8ZK4M1T2W3X4Y5Z6A7", "6F1C2A9E-1D7B-4C55-9A39-0D9C1E2F3A4B"},
		{"empty tenant", "01JF2Q0H8ZK4M1T2W3X4Y5Z6A7", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Origin(tt.install, tt.tenant); !errors.Is(err, ErrOrigin) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	// Signer and verifier agree through Origin.
	s, err := NewFileSigner("memvoy-ledger-test", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	vkey, err := note.NewEd25519VerifierKey(s.KeyName(), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := SignCheckpointWith(context.Background(), Checkpoint{Origin: got, Size: 3, Time: t0}, s, vkey)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(s.KeyName(), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenCheckpoint(msg, note.VerifierList(v), got); err != nil {
		t.Fatal(err)
	}
}

// skeyFor builds a signed-note private key string the way note.GenerateKey
// does, from a fixed seed.
func skeyFor(name string, seed []byte) string {
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	id := KeyID(name, pub)
	return "PRIVATE+KEY+" + name + "+" + hex.EncodeToString(id[:]) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{0x01}, seed...))
}

func TestParseSignerKey(t *testing.T) {
	const name = "memvoy-ledger-01JF0000000000000000000000-01JF0000000000000000000001"
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{skey, skey + "\n", "  " + skey + "\r\n"} {
		s, err := ParseSignerKey(in)
		if err != nil {
			t.Fatalf("ParseSignerKey: %v", err)
		}
		got, err := note.NewEd25519VerifierKey(s.KeyName(), s.PublicKey())
		if err != nil || got != vkey {
			t.Fatalf("verifier key = %q, %v; want %q", got, err, vkey)
		}
		c := Checkpoint{Origin: "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/" + tenant, Size: 1, Time: t0}
		if _, err := SignCheckpointWith(context.Background(), c, s, vkey); err != nil {
			t.Fatalf("SignCheckpointWith: %v", err)
		}
	}

	// The vector key, written as a key file, signs exactly like NewFileSigner.
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	s, err := ParseSignerKey(skeyFor("memvoy-ledger-202612", seed))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := NewFileSigner("memvoy-ledger-202612", seed)
	if s.KeyName() != want.KeyName() || !s.PublicKey().Equal(want.PublicKey()) {
		t.Fatal("ParseSignerKey and NewFileSigner disagree")
	}
}

func TestParseSignerKeyRejects(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	good := skeyFor("memvoy-ledger-1", seed)
	parts := strings.Split(good, "+")
	_, vkey, err := note.GenerateKey(rand.Reader, "memvoy-ledger-1")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":         "",
		"verifier key":  vkey,
		"bad key id":    strings.Join([]string{parts[0], parts[1], parts[2], "00000000", parts[4]}, "+"),
		"slash in name": skeyFor("memvoy/ledger", seed),
		"long name":     skeyFor(strings.Repeat("k", 129), seed),
		"short seed":    "PRIVATE+KEY+k+00000000+" + base64.StdEncoding.EncodeToString(append([]byte{0x01}, seed[:31]...)),
		"other alg":     strings.Join([]string{parts[0], parts[1], parts[2], parts[3], base64.StdEncoding.EncodeToString(append([]byte{0x02}, seed...))}, "+"),
		"two lines":     good + "\n" + good,
	}
	for name, in := range cases {
		s, err := ParseSignerKey(in)
		if !errors.Is(err, ErrSignerKey) || s != nil {
			t.Errorf("%s: got %v, %v; want ErrSignerKey", name, s, err)
			continue
		}
		if strings.Contains(err.Error(), parts[4]) || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("%s: error leaks the key: %v", name, err)
		}
	}
}

// plusSeed returns a seed whose public key's base64 contains '+', so code
// that splits a key string on '+' without a limit breaks on it.
func plusSeed(t *testing.T, name string) []byte {
	t.Helper()
	for i := 0; i < 1000; i++ {
		h := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		seed := h[:]
		vkey, err := note.NewEd25519VerifierKey(name, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(vkey, "+") > 2 && strings.Count(skeyFor(name, seed), "+") > 4 {
			return seed
		}
	}
	t.Fatal("no seed with '+' in both keys")
	return nil
}

// Base64 key material may contain '+', the field separator: both key
// strings must still parse (about half of all random keys hit this).
func TestKeysWithPlusInBase64(t *testing.T) {
	const name = "memvoy-ledger-plus"
	seed := plusSeed(t, name)
	s, err := ParseSignerKey(skeyFor(name, seed))
	if err != nil {
		t.Fatalf("ParseSignerKey: %v", err)
	}
	vkey, err := note.NewEd25519VerifierKey(name, s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	cp := Checkpoint{Origin: "memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/" + tenant, Size: 1, Time: t0}
	if _, err := SignCheckpointWith(context.Background(), cp, s, vkey); err != nil {
		t.Fatalf("SignCheckpointWith: %v", err)
	}
}
