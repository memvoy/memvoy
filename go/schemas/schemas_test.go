package schemas

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/memvoy/memvoy/go/ledger"
)

var (
	repo     = filepath.Join("..", "..")
	examples = filepath.Join(repo, "testdata", "schemas")
	// examplesV2 holds fixtures only v2 has: each valid one fails v1.
	examplesV2 = filepath.Join(repo, "testdata", "schemas-v2")
)

// TestEmbeddedCopyMatchesSource is the CI check that each go/schemas/v<N>
// is a byte-identical copy of schemas/v<N>, and that Versions lists every
// version directory.
func TestEmbeddedCopyMatchesSource(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join(repo, "schemas", "v*"))
	if err != nil {
		t.Fatal(err)
	}
	var have []int
	for _, d := range dirs {
		v, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(d), "v"))
		if err != nil {
			t.Fatalf("%s: not a version directory", d)
		}
		have = append(have, v)
	}
	slices.Sort(have)
	if !slices.Equal(have, Versions) {
		t.Fatalf("schemas/ has versions %v, Versions is %v", have, Versions)
	}
	for _, v := range Versions {
		root := "v" + strconv.Itoa(v)
		t.Run(root, func(t *testing.T) { embeddedCopyMatches(t, root) })
	}
}

func embeddedCopyMatches(t *testing.T, root string) {
	source := filepath.Join(repo, "schemas", root)
	want := map[string][]byte{}
	err := filepath.WalkDir(source, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(source, p)
		b, err := os.ReadFile(p)
		want[root+"/"+filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]byte{}
	err = fs.WalkDir(FS(), root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(FS(), p)
		got[p] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for p, b := range want {
		if g, ok := got[p]; !ok || !bytes.Equal(g, b) {
			t.Errorf("%s differs from schemas/%s; run: go generate ./schemas (in go/)", p, root)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s is not in schemas/%s; run: go generate ./schemas (in go/)", p, root)
		}
	}
	if len(want) < 30 {
		t.Fatalf("only %d schema files found", len(want))
	}
}

func jsonPathToPointer(p string) string {
	p = strings.TrimPrefix(p, "$")
	p = strings.ReplaceAll(p, "[", ".")
	p = strings.ReplaceAll(p, "]", "")
	return strings.ReplaceAll(p, ".", "/")
}

type fixture struct {
	form Form
	kind string
	path string
}

// fixtures lists the wire, ledger and batch fixtures under root with their
// form and kind.
func fixtures(t *testing.T, root string) []fixture {
	t.Helper()
	var out []fixture
	for _, form := range []Form{Wire, Ledgered} {
		dir := map[Form]string{Wire: "events", Ledgered: "ledger"}[form]
		kinds, err := os.ReadDir(filepath.Join(root, dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range kinds {
			paths, _ := filepath.Glob(filepath.Join(root, dir, k.Name(), "*.json"))
			for _, p := range paths {
				kind := k.Name()
				if kind == "audit" {
					kind = "audit.view_content" // audit.json covers every audit.* kind
				}
				out = append(out, fixture{form, kind, p})
			}
		}
	}
	paths, _ := filepath.Glob(filepath.Join(root, "batch", "*.json"))
	for _, p := range paths {
		out = append(out, fixture{Batch, "batch", p})
	}
	return out
}

func run(f fixture, version int, doc []byte) error {
	switch f.form {
	case Wire:
		return ValidateWire(f.kind, version, doc)
	case Ledgered:
		return ValidateLedgered(f.kind, version, doc)
	}
	return ValidateBatch(version, doc)
}

// The shared fixtures hold in every version (every v1 document is a valid
// v2 one, and v2 rejects what v1 rejects); the v2 ones in v2.
func TestFixtures(t *testing.T) {
	for _, v := range Versions {
		t.Run("v"+strconv.Itoa(v), func(t *testing.T) { fixturesHold(t, examples, v, 80) })
	}
	fixturesHold(t, examplesV2, 2, 4)
}

// v2-only valid fixtures are v2 features: v1 rejects each one.
func TestV2FixturesFailV1(t *testing.T) {
	for _, f := range fixtures(t, examplesV2) {
		if !strings.HasPrefix(filepath.Base(f.path), "valid-") {
			continue
		}
		doc, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		if run(f, 1, doc) == nil {
			t.Errorf("%s is valid v1: move it to testdata/schemas", f.path)
		}
	}
}

func fixturesHold(t *testing.T, root string, version, atLeast int) {
	raw, err := os.ReadFile(filepath.Join(root, "invalid-expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]struct {
		JSONPath  string `json:"json_path"`
		Validator string `json:"validator"`
	}
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatal(err)
	}
	fs := fixtures(t, root)
	if len(fs) < atLeast {
		t.Fatalf("only %d fixtures found", len(fs))
	}
	for _, f := range fs {
		rel, _ := filepath.Rel(root, f.path)
		rel = filepath.ToSlash(rel)
		t.Run(rel, func(t *testing.T) {
			doc, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			err = run(f, version, doc)
			if strings.HasPrefix(filepath.Base(f.path), "valid-") {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if errors.Is(err, ErrNotJSON) {
				// Rejected before the schema: only fixtures that are not
				// canonical JSON (e.g. numbers beyond 2^53) may end here.
				if _, cerr := ledger.Canonicalize(doc); cerr == nil {
					t.Fatalf("canonical document rejected as not JSON")
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted or wrong error: %v", err)
			}
			want, ok := expected[rel]
			if !ok {
				t.Fatal("invalid fixture missing from invalid-expected.json")
			}
			is := Issue{Pointer: jsonPathToPointer(want.JSONPath), Keyword: want.Validator}
			if !slices.Contains(ve.Issues, is) {
				t.Fatalf("want %+v among %+v", is, ve.Issues)
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Fatal("error text echoes a document value")
			}
		})
	}
}

const canary = "CANARY-schemas-7f3a"

func TestValidateRejects(t *testing.T) {
	good, err := os.ReadFile(filepath.Join(examples, "ledger", "ledger.redact", "valid-redact.json"))
	if err != nil {
		t.Fatal(err)
	}
	g := string(bytes.TrimSpace(good))
	tests := []struct {
		name    string
		form    Form
		kind    string
		version int
		doc     string
		want    error
	}{
		{"valid", Ledgered, "ledger.redact", 1, g, nil},
		{"version 2", Ledgered, "ledger.redact", 2, g, nil},
		{"version 3", Ledgered, "ledger.redact", 3, g, ErrUnsupportedVersion},
		{"version 0", Ledgered, "ledger.redact", 0, g, ErrUnsupportedVersion},
		{"unknown kind", Ledgered, "ledger.nope", 1, g, ErrUnknownKind},
		{"wire form has no ledger.redact", Wire, "ledger.redact", 1, g, ErrUnknownKind},
		{"not json", Ledgered, "ledger.redact", 1, `{"kind":`, ErrNotJSON},
		{"string top level", Ledgered, "ledger.redact", 1, `"x"`, ErrNotJSON},
		{"duplicate key", Ledgered, "ledger.redact", 1, strings.Replace(g, `"kind": "ledger.redact"`, `"kind": "ledger.redact", "kind": "ledger.redact"`, 1), ErrNotJSON},
		{"invalid utf-8", Ledgered, "ledger.redact", 1, strings.Replace(g, `"user_request"`, "\"\xff\"", 1), ErrNotJSON},
		{"unsafe number", Ledgered, "producer.close", 1, `{"kind":"producer.close","producer_ulid":"01JF2Q0H8ZK4M1T2W3X4Y5Z6A7","final_seq":9007199254740993}`, ErrNotJSON},
		{"miscased key", Ledgered, "ledger.redact", 1, strings.Replace(g, `"command_id"`, `"Command_id"`, 1), ErrInvalid},
		{"extra key", Ledgered, "ledger.redact", 1, strings.Replace(g, `{`, `{"note": "`+canary+`", `, 1), ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validate(tt.form, tt.kind, tt.version, []byte(tt.doc))
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestErrorsNeverEchoValues: keys and values the caller controls never
// reach the error text, even in pointers.
func TestErrorsNeverEchoValues(t *testing.T) {
	ev, err := os.ReadFile(filepath.Join(examples, "events", "memory.write", "valid-5.5-example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(ev, &m); err != nil {
		t.Fatal(err)
	}
	docs := map[string]func(map[string]any){
		"unexpected key":      func(m map[string]any) { m[canary] = 1 },
		"unexpected key text": func(m map[string]any) { m["text"] = canary },
		"bad scope key": func(m map[string]any) {
			m["scope"] = map[string]any{canary + " x": map[string]any{"v": canary, "h": "k1:x"}}
		},
		"bad scope value": func(m map[string]any) { m["scope"] = map[string]any{"user_id": canary} },
		"bad kind":        func(m map[string]any) { m["kind"] = canary },
	}
	for name, mutate := range docs {
		t.Run(name, func(t *testing.T) {
			c := map[string]any{}
			for k, v := range m {
				c[k] = v
			}
			mutate(c)
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			err = ValidateWire("memory.write", 1, b)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Fatalf("error echoes caller data: %v", err)
			}
		})
	}
}

func TestKinds(t *testing.T) {
	wire, err := Kinds(Wire, 1)
	if err != nil {
		t.Fatal(err)
	}
	led, err := Kinds(Ledgered, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"run.start", "memory.write", "producer.batch", "audit.view_content", "audit.login"} {
		if !slices.Contains(wire, k) {
			t.Errorf("wire kinds lack %s", k)
		}
	}
	for _, k := range []string{"memory.write", "ledger.redact", "ledger.key_rotate", "ledger.restore", "ledger.archive", "redact.residual"} {
		if !slices.Contains(led, k) {
			t.Errorf("ledgered kinds lack %s", k)
		}
	}
	// Every audit.* kind is ledgered (by the server producer), the same set
	// as on the wire.
	var wireAudit, ledAudit []string
	for _, k := range wire {
		if strings.HasPrefix(k, "audit.") {
			wireAudit = append(wireAudit, k)
		}
	}
	for _, k := range led {
		if strings.HasPrefix(k, "audit.") {
			ledAudit = append(ledAudit, k)
		}
	}
	if len(wireAudit) < 14 || !slices.Equal(wireAudit, ledAudit) {
		t.Errorf("audit kinds: wire %v, ledgered %v", wireAudit, ledAudit)
	}
	if n := len(led) - len(ledAudit); n != 34 {
		t.Errorf("%d ledgered kinds besides audit.*, want 34", n)
	}
	// v2 changes memory.read only: the same kinds in every form.
	for _, f := range []Form{Wire, Ledgered, Batch} {
		k1, err1 := Kinds(f, 1)
		k2, err2 := Kinds(f, 2)
		if err1 != nil || err2 != nil || !slices.Equal(k1, k2) {
			t.Errorf("%s kinds: v1 %v (%v), v2 %v (%v)", f, k1, err1, k2, err2)
		}
	}
	if _, err := Kinds(Wire, 3); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatal("version 3 accepted")
	}
}
