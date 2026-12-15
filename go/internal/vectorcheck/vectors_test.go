package vectorcheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"golang.org/x/mod/sumdb/note"
)

func load(t *testing.T, group string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "vectors", group, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func canon(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func TestJCS(t *testing.T) {
	var v struct {
		Cases []struct{ Name, Input, Canonical, Sha256 string }
	}
	load(t, "jcs", &v)
	for _, c := range v.Cases {
		out, err := jcs.Transform([]byte(c.Input))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(out) != c.Canonical {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, out, c.Canonical)
		}
		if hex.EncodeToString(sum(out)) != c.Sha256 {
			t.Errorf("%s: sha256 mismatch", c.Name)
		}
	}
}

func TestKeys(t *testing.T) {
	var v struct {
		HmacKey string `json:"hmac_key"`
		Parsed  struct {
			Tenant  string
			Kid     int
			RootHex string `json:"root_hex"`
		}
		PurposeKeys []struct {
			Purpose string
			KeyHex  string `json:"key_hex"`
		} `json:"purpose_keys"`
		KeyedHashes []struct {
			Purpose   string
			Input     *string
			InputJSON any `json:"input_json"`
			JCS       string
			Hash      string
		} `json:"keyed_hashes"`
		Invalid []string `json:"invalid_hmac_keys"`
	}
	load(t, "keys", &v)

	parse := func(s string) (string, int, []byte, error) {
		p := strings.SplitN(s, ".", 4)
		if len(p) != 4 || p[0] != "mvk1" {
			return "", 0, nil, fmt.Errorf("bad key")
		}
		kid, err := strconv.Atoi(p[2])
		if err != nil || kid < 1 {
			return "", 0, nil, fmt.Errorf("bad kid")
		}
		root, err := base64.StdEncoding.Strict().DecodeString(p[3])
		if err != nil || len(root) != 32 {
			return "", 0, nil, fmt.Errorf("bad secret")
		}
		return p[1], kid, root, nil
	}
	tenant, kid, root, err := parse(v.HmacKey)
	if err != nil || tenant != v.Parsed.Tenant || kid != v.Parsed.Kid || hex.EncodeToString(root) != v.Parsed.RootHex {
		t.Fatalf("parse mvk1: %v", err)
	}
	for _, bad := range v.Invalid {
		if _, _, _, err := parse(bad); err == nil {
			t.Errorf("accepted invalid key %q", bad)
		}
	}
	keys := map[string][]byte{}
	for _, pk := range v.PurposeKeys {
		k, err := hkdf.Key(sha256.New, root, []byte("memvoy/hkdf/v1"), "memvoy/v1/"+pk.Purpose+"/"+tenant, 32)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(k) != pk.KeyHex {
			t.Errorf("purpose key %s mismatch", pk.Purpose)
		}
		keys[pk.Purpose] = k
	}
	for _, h := range v.KeyedHashes {
		var data []byte
		if h.InputJSON != nil {
			data = canon(t, h.InputJSON)
			if string(data) != h.JCS {
				t.Errorf("%s: JCS of input mismatch", h.Purpose)
			}
		} else {
			data = []byte(*h.Input)
		}
		m := hmac.New(sha256.New, keys[h.Purpose])
		m.Write(data)
		got := fmt.Sprintf("k%d:%s", kid, base64.RawURLEncoding.EncodeToString(m.Sum(nil)))
		if got != h.Hash {
			t.Errorf("%s keyed hash mismatch: got %s want %s", h.Purpose, got, h.Hash)
		}
	}
}

type entryVector struct {
	Entry     map[string]any
	EntryJCS  string `json:"entry_jcs"`
	EntryHash string `json:"entry_hash"`
	SaltB64   string `json:"salt_b64"`
	Payload   string `json:"payload_jcs"`
}

func TestEntryAndPayloadHashes(t *testing.T) {
	var v struct{ Entries []entryVector }
	load(t, "entry", &v)
	prev := strings.Repeat("0", 64)
	for i, e := range v.Entries {
		salt, _ := base64.StdEncoding.DecodeString(e.SaltB64)
		ph := hex.EncodeToString(sum([]byte{0x02}, salt, []byte(e.Payload)))
		if ph != e.Entry["payload_hash"] {
			t.Errorf("entry %d: payload hash mismatch", i)
		}
		ej := canon(t, e.Entry)
		if string(ej) != e.EntryJCS {
			t.Errorf("entry %d: JCS mismatch\n got %s\nwant %s", i, ej, e.EntryJCS)
		}
		if hex.EncodeToString(sum([]byte{0x00}, ej)) != e.EntryHash {
			t.Errorf("entry %d: entry hash mismatch", i)
		}
		if e.Entry["prev_hash"] != prev {
			t.Errorf("entry %d: chain broken", i)
		}
		prev = e.EntryHash
	}
}

func root(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		return sum(nil)
	case 1:
		return leaves[0]
	}
	k := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	return sum([]byte{0x01}, root(leaves[:k]), root(leaves[k:]))
}

func TestMerkle(t *testing.T) {
	var v struct {
		Leaves []string
		Trees  []struct {
			Size         int
			Root         string
			CompactRange []string `json:"compact_range"`
		}
	}
	load(t, "merkle", &v)
	leaves := make([][]byte, len(v.Leaves))
	for i, l := range v.Leaves {
		leaves[i] = unhex(t, l)
	}
	for _, tr := range v.Trees {
		if got := hex.EncodeToString(root(leaves[:tr.Size])); got != tr.Root {
			t.Errorf("size %d: root %s want %s", tr.Size, got, tr.Root)
		}
		// Compact range: perfect subtrees for each set bit of size, largest first.
		var want []string
		start := 0
		for b := 63; b >= 0; b-- {
			if n := 1 << b; tr.Size&n != 0 {
				want = append(want, hex.EncodeToString(root(leaves[start:start+n])))
				start += n
			}
		}
		if strings.Join(want, ",") != strings.Join(tr.CompactRange, ",") {
			t.Errorf("size %d: compact range mismatch", tr.Size)
		}
	}
}

func TestSignedNotes(t *testing.T) {
	var v struct {
		Key struct {
			Name        string
			SeedHex     string `json:"seed_hex"`
			PublicHex   string `json:"public_hex"`
			KeyIDHex    string `json:"key_id_hex"`
			VerifierKey string `json:"verifier_key"`
		}
		Checkpoints []struct {
			TreeSize   int `json:"tree_size"`
			Body, Note string
		}
		InvalidNotes []struct{ Why, Note string } `json:"invalid_notes"`
	}
	load(t, "note", &v)
	seed := unhex(t, v.Key.SeedHex)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != v.Key.PublicHex {
		t.Fatal("public key mismatch")
	}
	id := sum([]byte(v.Key.Name), []byte("\n"), []byte{0x01}, pub)[:4]
	if hex.EncodeToString(id) != v.Key.KeyIDHex {
		t.Fatal("key id mismatch")
	}
	skey := fmt.Sprintf("PRIVATE+KEY+%s+%s+%s", v.Key.Name, v.Key.KeyIDHex,
		base64.StdEncoding.EncodeToString(append([]byte{0x01}, seed...)))
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(v.Key.VerifierKey)
	if err != nil {
		t.Fatal(err)
	}
	vs := note.VerifierList(verifier)
	for _, cp := range v.Checkpoints {
		signed, err := note.Sign(&note.Note{Text: cp.Body}, signer)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(signed, []byte(cp.Note)) {
			t.Errorf("tree %d: signed note differs\n got %q\nwant %q", cp.TreeSize, signed, cp.Note)
		}
		n, err := note.Open([]byte(cp.Note), vs)
		if err != nil || n.Text != cp.Body {
			t.Errorf("tree %d: open: %v", cp.TreeSize, err)
		}
		if lines := strings.Split(cp.Body, "\n"); lines[1] != strconv.Itoa(cp.TreeSize) {
			t.Errorf("tree %d: size line %q", cp.TreeSize, lines[1])
		}
	}
	for _, bad := range v.InvalidNotes {
		if _, err := note.Open([]byte(bad.Note), vs); err == nil {
			t.Errorf("accepted invalid note: %s", bad.Why)
		}
	}
}

func TestCommandAndGrantSignatures(t *testing.T) {
	var v struct {
		Command struct {
			SeedHex   string `json:"seed_hex"`
			PublicHex string `json:"public_hex"`
			Command   map[string]any
			JCS       string
			Signature string
		}
		ViewGrant struct {
			SeedHex string `json:"seed_hex"`
			Body    map[string]any
			Token   string
		} `json:"view_grant"`
	}
	load(t, "signatures", &v)

	c := v.Command
	cj := canon(t, c.Command)
	if string(cj) != c.JCS {
		t.Fatalf("command JCS mismatch\n got %s\nwant %s", cj, c.JCS)
	}
	ck := ed25519.NewKeyFromSeed(unhex(t, c.SeedHex))
	msg := append([]byte("memvoy-command-v1\n"), cj...)
	if got := base64.RawURLEncoding.EncodeToString(ed25519.Sign(ck, msg)); got != c.Signature {
		t.Errorf("command signature mismatch")
	}

	g := v.ViewGrant
	gk := ed25519.NewKeyFromSeed(unhex(t, g.SeedHex))
	gj := canon(t, g.Body)
	sig := ed25519.Sign(gk, append([]byte("memvoy-view-grant-v1\n"), gj...))
	token := base64.RawURLEncoding.EncodeToString(gj) + "." + base64.RawURLEncoding.EncodeToString(sig)
	if token != g.Token {
		t.Errorf("view grant token mismatch\n got %s\nwant %s", token, g.Token)
	}
}
