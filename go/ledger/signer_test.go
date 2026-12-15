package ledger

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

func TestFileSignerMatchesVectors(t *testing.T) {
	var v struct {
		Key struct {
			Name    string
			SeedHex string `json:"seed_hex"`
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
		trusted := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		got, err := SignCheckpointWith(context.Background(), cp, s, trusted)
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
	trusted := good.PublicKey()
	other := ed25519.NewKeyFromSeed(append(make([]byte, 31), 1))
	wrongSeed, err := NewFileSigner("memvoy-ledger-test", append(make([]byte, 31), 1)) // test-only key
	if err != nil {
		t.Fatal(err)
	}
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
		trusted ed25519.PublicKey
		ctx     context.Context
		want    error
	}{
		{"signer error", fakeSigner{"k", trusted, func(context.Context, []byte) ([]byte, error) { return nil, errKMS }}, trusted, context.Background(), ErrSignerFailed},
		{"wrong key", fakeSigner{"k", trusted, signWith(other)}, trusted, context.Background(), ErrSignatureInvalid},
		{"garbage signature", fakeSigner{"k", trusted, func(context.Context, []byte) ([]byte, error) { return make([]byte, 64), nil }}, trusted, context.Background(), ErrSignatureInvalid},
		{"cancelled context", good, trusted, cancelled(), context.Canceled},
		// The signer is consistent with itself but holds a key the
		// installation does not trust: refused before Sign is called.
		{"wrong seed signer", fakeSigner{"memvoy-ledger-test", wrongSeed.PublicKey(), noCall}, trusted, context.Background(), ErrSignerKeyMismatch},
		{"wrong seed file signer", wrongSeed, trusted, context.Background(), ErrSignerKeyMismatch},
		{"no trusted key", good, nil, context.Background(), ErrSignerKeyMismatch},
		{"short public key", fakeSigner{"k", trusted[:31], noCall}, trusted, context.Background(), ErrSignerFailed},
		{"nil public key", fakeSigner{"k", nil, noCall}, trusted, context.Background(), ErrSignerFailed},
		{"bad key name", fakeSigner{"k+1", trusted, noCall}, trusted, context.Background(), ErrSignerFailed},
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
	msg, err := SignCheckpointWith(context.Background(), Checkpoint{Origin: got, Size: 3, Time: t0}, s, s.PublicKey())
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
