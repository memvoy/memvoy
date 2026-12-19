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
	"errors"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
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

// casefold applies the vendored Unicode 15.1.0 full case folding table (testdata/unicode), the one
// the SDKs use for sentence fingerprints and git author emails.
func casefold(t *testing.T, s string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "unicode", "casefold-15.1.0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	table := map[rune]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		from, to, ok := strings.Cut(line, "; ")
		cp, err := strconv.ParseUint(from, 16, 32)
		if !ok || err != nil {
			t.Fatalf("casefold table line %q", line)
		}
		var out []rune
		for _, f := range strings.Fields(to) {
			r, err := strconv.ParseUint(f, 16, 32)
			if err != nil {
				t.Fatalf("casefold table line %q", line)
			}
			out = append(out, rune(r))
		}
		table[rune(cp)] = string(out)
	}
	var sb strings.Builder
	for _, r := range s {
		if f, ok := table[r]; ok {
			sb.WriteString(f)
		} else {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// canon canonicalizes raw JSON bytes (never a re-marshalled map, which would
// hide duplicate keys and lone surrogates). cyberphone rejects duplicates,
// lone surrogates, invalid UTF-8, NaN and overflow; numbers whose value is
// beyond ±(2^53-1) are rejected here, however they are spelled.
func canon(raw []byte) ([]byte, error) {
	if t := bytes.TrimLeft(raw, " \t\r\n"); len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return nil, errors.New("top level must be an object or array")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if n, ok := tok.(json.Number); ok {
			f, err := strconv.ParseFloat(string(n), 64)
			if err != nil || math.Abs(f) > 1<<53-1 {
				return nil, errors.New("number outside ±(2^53-1)")
			}
		}
	}
	return jcs.Transform(raw)
}

func mustCanon(t *testing.T, raw []byte) []byte {
	t.Helper()
	out, err := canon(raw)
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
		Cases      []struct{ Name, Input, Canonical, Sha256 string }
		MustReject []struct {
			Name     string
			InputB64 string `json:"input_b64"`
		} `json:"must_reject"`
	}
	load(t, "jcs", &v)
	for _, c := range v.Cases {
		out, err := canon([]byte(c.Input))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(out) != c.Canonical {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, out, c.Canonical)
		}
		if hex.EncodeToString(sum(out)) != c.Sha256 {
			t.Errorf("%s: sha256 mismatch", c.Name)
		}
		if again, err := canon(out); err != nil || !bytes.Equal(again, out) {
			t.Errorf("%s: canonical output does not re-canonicalize to itself", c.Name)
		}
	}
	for _, c := range v.MustReject {
		raw, _ := base64.StdEncoding.DecodeString(c.InputB64)
		if _, err := canon(raw); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
}

var mvk1 = regexp.MustCompile(`^mvk1\.([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([1-9][0-9]{0,3})\.([A-Za-z0-9+/]{43}=)$`)

func parseMvk1(s string) (string, int, []byte, error) {
	m := mvk1.FindStringSubmatch(s)
	if m == nil {
		return "", 0, nil, errors.New("bad key")
	}
	kid, _ := strconv.Atoi(m[2])
	root, err := base64.StdEncoding.Strict().DecodeString(m[3])
	if err != nil || len(root) != 32 {
		return "", 0, nil, errors.New("bad secret")
	}
	return m[1], kid, root, nil
}

func purposeKey(t *testing.T, root []byte, purpose, tenant string) []byte {
	k, err := hkdf.Key(sha256.New, root, []byte("memvoy/hkdf/v1"), "memvoy/v1/"+purpose+"/"+tenant, 32)
	if err != nil {
		t.Fatal(err)
	}
	return k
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
			Purpose, Tenant string
			KeyHex          string `json:"key_hex"`
		} `json:"purpose_keys"`
		KeyedHashes []struct {
			Purpose, Tenant, Normalized, JCS, Hash string
			HmacKey                                string          `json:"hmac_key"`
			Input                                  *string         `json:"input"`
			InputJSON                              json.RawMessage `json:"input_json"`
		} `json:"keyed_hashes"`
		Invalid []struct{ Why, Key string } `json:"invalid_hmac_keys"`
	}
	load(t, "keys", &v)
	tenant, kid, root, err := parseMvk1(v.HmacKey)
	if err != nil || tenant != v.Parsed.Tenant || kid != v.Parsed.Kid || hex.EncodeToString(root) != v.Parsed.RootHex {
		t.Fatalf("parse mvk1: %v", err)
	}
	for _, bad := range v.Invalid {
		if _, _, _, err := parseMvk1(bad.Key); err == nil {
			t.Errorf("accepted invalid key (%s)", bad.Why)
		}
	}
	for _, pk := range v.PurposeKeys {
		tn := tenant
		if pk.Tenant != "" {
			tn = pk.Tenant
		}
		if hex.EncodeToString(purposeKey(t, root, pk.Purpose, tn)) != pk.KeyHex {
			t.Errorf("purpose key %s/%s mismatch", pk.Purpose, tn)
		}
	}
	for i, h := range v.KeyedHashes {
		tn, kd, rt := tenant, kid, root
		if h.HmacKey != "" {
			if tn, kd, rt, err = parseMvk1(h.HmacKey); err != nil {
				t.Fatal(err)
			}
		}
		if h.Tenant != "" {
			tn = h.Tenant
		}
		var data []byte
		switch {
		case h.InputJSON != nil:
			data = mustCanon(t, h.InputJSON)
			if string(data) != h.JCS {
				t.Errorf("%d %s: JCS of input mismatch", i, h.Purpose)
			}
		case h.Purpose == "host":
			n := strings.TrimSuffix(*h.Input, ".")
			n = strings.Map(func(r rune) rune {
				if r >= 'A' && r <= 'Z' {
					return r + 32
				}
				return r
			}, n)
			if n != h.Normalized {
				t.Errorf("host normalization: got %q want %q", n, h.Normalized)
			}
			data = []byte(n)
		case h.Purpose == "native" && h.Normalized != "":
			if n := casefold(t, *h.Input); n != h.Normalized {
				t.Errorf("email folding: got %q want %q", n, h.Normalized)
			}
			data = []byte(h.Normalized)
		default:
			data = []byte(*h.Input)
		}
		m := hmac.New(sha256.New, purposeKey(t, rt, h.Purpose, tn))
		m.Write(data)
		mac := m.Sum(nil)
		if h.Purpose == "sentence" {
			mac = mac[:16]
		}
		if got := fmt.Sprintf("k%d:%s", kd, base64.RawURLEncoding.EncodeToString(mac)); got != h.Hash {
			t.Errorf("%d %s keyed hash mismatch: got %s want %s", i, h.Purpose, got, h.Hash)
		}
	}
}

type entryVector struct {
	Entry     json.RawMessage
	EntryJCS  string `json:"entry_jcs"`
	EntryHash string `json:"entry_hash"`
	SaltB64   string `json:"salt_b64"`
	Payload   string `json:"payload_jcs"`
}

func checkEntry(t *testing.T, e entryVector) (prev string) {
	t.Helper()
	var fields struct {
		PayloadHash string `json:"payload_hash"`
		PrevHash    string `json:"prev_hash"`
	}
	if err := json.Unmarshal(e.Entry, &fields); err != nil {
		t.Fatal(err)
	}
	salt, _ := base64.StdEncoding.DecodeString(e.SaltB64)
	if string(mustCanon(t, []byte(e.Payload))) != e.Payload {
		t.Errorf("payload not canonical")
	}
	if hex.EncodeToString(sum([]byte{0x02}, salt, []byte(e.Payload))) != fields.PayloadHash {
		t.Errorf("payload hash mismatch")
	}
	ej := mustCanon(t, e.Entry)
	if string(ej) != e.EntryJCS {
		t.Errorf("entry JCS mismatch\n got %s\nwant %s", ej, e.EntryJCS)
	}
	if hex.EncodeToString(sum([]byte{0x00}, ej)) != e.EntryHash {
		t.Errorf("entry hash mismatch")
	}
	return fields.PrevHash
}

func TestEntryAndPayloadHashes(t *testing.T) {
	var v struct{ Entries, Standalone []entryVector }
	load(t, "entry", &v)
	prev := strings.Repeat("0", 64)
	for i, e := range v.Entries {
		if checkEntry(t, e) != prev {
			t.Errorf("entry %d: chain broken", i)
		}
		prev = e.EntryHash
	}
	if len(v.Standalone) == 0 {
		t.Fatal("no standalone entries")
	}
	for _, e := range v.Standalone {
		checkEntry(t, e)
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

type merkleVectors struct {
	Leaves []string
	Trees  []struct {
		Size         int
		Root         string
		CompactRange []string `json:"compact_range"`
	}
}

type memHashes map[int64]tlog.Hash

func (m memHashes) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		h, ok := m[x]
		if !ok {
			return nil, fmt.Errorf("missing stored hash %d", x)
		}
		out[i] = h
	}
	return out, nil
}

func TestMerkle(t *testing.T) {
	var v merkleVectors
	load(t, "merkle", &v)
	leaves := make([][]byte, len(v.Leaves))
	stored := memHashes{}
	for i, l := range v.Leaves {
		leaves[i] = unhex(t, l)
		// Third opinion: x/mod/sumdb/tlog stores the leaf hash as the record hash.
		var lh tlog.Hash
		copy(lh[:], leaves[i])
		hs, err := tlog.StoredHashesForRecordHash(int64(i), lh, stored)
		if err != nil {
			t.Fatal(err)
		}
		for j, h := range hs {
			stored[tlog.StoredHashIndex(0, int64(i))+int64(j)] = h
		}
	}
	for _, tr := range v.Trees {
		if got := hex.EncodeToString(root(leaves[:tr.Size])); got != tr.Root {
			t.Errorf("size %d: root %s want %s", tr.Size, got, tr.Root)
		}
		if tr.Size > 0 {
			th, err := tlog.TreeHash(int64(tr.Size), stored)
			if err != nil || hex.EncodeToString(th[:]) != tr.Root {
				t.Errorf("size %d: tlog.TreeHash disagrees (%v)", tr.Size, err)
			}
		}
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
	var mv merkleVectors
	load(t, "merkle", &mv)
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
		lines := strings.Split(cp.Body, "\n")
		if lines[1] != strconv.Itoa(cp.TreeSize) {
			t.Errorf("tree %d: size line %q", cp.TreeSize, lines[1])
		}
		r, _ := base64.StdEncoding.DecodeString(lines[2])
		if hex.EncodeToString(r) != mv.Trees[cp.TreeSize].Root || mv.Trees[cp.TreeSize].Size != cp.TreeSize {
			t.Errorf("tree %d: checkpoint root is not the Merkle root", cp.TreeSize)
		}
		if lines[3] != "chain "+mv.Leaves[cp.TreeSize-1] {
			t.Errorf("tree %d: chain line is not the last entry hash", cp.TreeSize)
		}
	}
	for _, bad := range v.InvalidNotes {
		if _, err := note.Open([]byte(bad.Note), vs); err == nil {
			t.Errorf("accepted invalid note: %s", bad.Why)
		}
	}
}

var sig86 = regexp.MustCompile(`^[A-Za-z0-9_-]{86}$`)

func b64uStrict(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func verifyCommand(pub ed25519.PublicKey, command json.RawMessage, sig string) bool {
	if !sig86.MatchString(sig) {
		return false
	}
	s, err := b64uStrict(sig)
	if err != nil {
		return false
	}
	c, err := canon(command)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, append([]byte("memvoy-command-v1\n"), c...), s)
}

func openGrant(pub ed25519.PublicKey, token string) ([]byte, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || !sig86.MatchString(parts[1]) {
		return nil, false
	}
	body, err1 := b64uStrict(parts[0])
	sig, err2 := b64uStrict(parts[1])
	if err1 != nil || err2 != nil || !ed25519.Verify(pub, append([]byte("memvoy-view-grant-v1\n"), body...), sig) {
		return nil, false
	}
	if c, err := canon(body); err != nil || !bytes.Equal(c, body) {
		return nil, false
	}
	return body, true
}

func TestCommandAndGrantSignatures(t *testing.T) {
	var v struct {
		Command struct {
			SeedHex   string `json:"seed_hex"`
			PublicHex string `json:"public_hex"`
			Command   json.RawMessage
			JCS       string
			Signature string
		}
		ViewGrant struct {
			SeedHex   string `json:"seed_hex"`
			PublicHex string `json:"public_hex"`
			Body      json.RawMessage
			Token     string
		} `json:"view_grant"`
		InvalidCommands []struct {
			Why       string
			Command   json.RawMessage
			Signature string
		} `json:"invalid_commands"`
		InvalidGrantTokens []struct{ Why, Token string } `json:"invalid_grant_tokens"`
	}
	load(t, "signatures", &v)

	c := v.Command
	cj := mustCanon(t, c.Command)
	if string(cj) != c.JCS {
		t.Fatalf("command JCS mismatch\n got %s\nwant %s", cj, c.JCS)
	}
	ck := ed25519.NewKeyFromSeed(unhex(t, c.SeedHex))
	if got := base64.RawURLEncoding.EncodeToString(ed25519.Sign(ck, append([]byte("memvoy-command-v1\n"), cj...))); got != c.Signature {
		t.Errorf("command signature mismatch")
	}
	cpub := ed25519.PublicKey(unhex(t, c.PublicHex))
	if !verifyCommand(cpub, c.Command, c.Signature) {
		t.Error("valid command rejected")
	}
	for _, bad := range v.InvalidCommands {
		if verifyCommand(cpub, bad.Command, bad.Signature) {
			t.Errorf("accepted invalid command: %s", bad.Why)
		}
	}

	g := v.ViewGrant
	gk := ed25519.NewKeyFromSeed(unhex(t, g.SeedHex))
	gj := mustCanon(t, g.Body)
	sig := ed25519.Sign(gk, append([]byte("memvoy-view-grant-v1\n"), gj...))
	if token := base64.RawURLEncoding.EncodeToString(gj) + "." + base64.RawURLEncoding.EncodeToString(sig); token != g.Token {
		t.Errorf("view grant token mismatch\n got %s\nwant %s", token, g.Token)
	}
	gpub := ed25519.PublicKey(unhex(t, g.PublicHex))
	if body, ok := openGrant(gpub, g.Token); !ok || !bytes.Equal(body, gj) {
		t.Error("valid grant rejected")
	}
	for _, bad := range v.InvalidGrantTokens {
		if _, ok := openGrant(gpub, bad.Token); ok {
			t.Errorf("accepted invalid grant token: %s", bad.Why)
		}
	}
}

// TestPlanHash rebuilds P from the plan.create chunks by the rule in the
// schema's $comment and checks the plan_hash each chunk carries.
func TestPlanHash(t *testing.T) {
	type chunk struct {
		PlanKind      string              `json:"plan_kind"`
		PlanHash      string              `json:"plan_hash"`
		ExpiresAt     string              `json:"expires_at"`
		Chunk         struct{ I, Of int } `json:"chunk"`
		Items         []json.RawMessage   `json:"items"`
		Counts        json.RawMessage     `json:"counts"`
		Refused       []json.RawMessage   `json:"refused"`
		Derived       []json.RawMessage   `json:"derived"`
		SubjectHashes json.RawMessage     `json:"subject_hashes"`
		Notices       json.RawMessage     `json:"notices"`
	}
	var v struct {
		Cases []struct {
			Name     string
			Entries  []chunk
			JCS      string
			PlanHash string `json:"plan_hash"`
		}
	}
	load(t, "plan_hash", &v)
	if len(v.Cases) < 2 {
		t.Fatal("no plan_hash cases")
	}
	for _, c := range v.Cases {
		chunks := slices.Clone(c.Entries)
		slices.SortFunc(chunks, func(a, b chunk) int { return a.Chunk.I - b.Chunk.I })
		type numbered struct {
			n   int
			raw json.RawMessage
		}
		var items []numbered
		refused, derived := []json.RawMessage{}, []json.RawMessage{}
		for _, ch := range chunks {
			for _, it := range ch.Items {
				var n struct{ N int }
				if err := json.Unmarshal(it, &n); err != nil {
					t.Fatal(err)
				}
				items = append(items, numbered{n.N, it})
			}
			refused = append(refused, ch.Refused...)
			derived = append(derived, ch.Derived...)
		}
		slices.SortFunc(items, func(a, b numbered) int { return a.n - b.n })
		raw := make([]json.RawMessage, len(items))
		for i, it := range items {
			raw[i] = it.raw
		}
		counts := chunks[0].Counts
		if len(counts) == 0 {
			counts = json.RawMessage("{}")
		}
		obj := map[string]any{"plan_kind": chunks[0].PlanKind, "expires_at": chunks[0].ExpiresAt,
			"items": raw, "counts": counts, "refused": refused, "derived": derived}
		if len(chunks[0].SubjectHashes) > 0 {
			obj["subject_hashes"] = chunks[0].SubjectHashes
		}
		if len(chunks[0].Notices) > 0 {
			obj["notices"] = chunks[0].Notices
		}
		p, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		body := mustCanon(t, p)
		if string(body) != c.JCS {
			t.Errorf("%s: JCS\n got %s\nwant %s", c.Name, body, c.JCS)
		}
		got := hex.EncodeToString(sum([]byte("memvoy-plan-v1\n"), body))
		if got != c.PlanHash {
			t.Errorf("%s: plan_hash %s, want %s", c.Name, got, c.PlanHash)
		}
		for _, ch := range c.Entries {
			if ch.PlanHash != got {
				t.Errorf("%s: chunk %d carries plan_hash %s, want %s", c.Name, ch.Chunk.I, ch.PlanHash, got)
			}
		}
	}
}
