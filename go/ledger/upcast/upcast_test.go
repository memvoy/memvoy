package upcast

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/memvoy/memvoy/go/ledger"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const canary = "CANARY-upcast-7f3a"

// renameOld is the test-only upcaster: v1 "old" becomes v2 "new".
func renameOld(p []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(p))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	if v, ok := m["old"]; ok {
		delete(m, "old")
		m["new"] = v
	}
	return json.Marshal(m)
}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	r, err := New(2, Upcaster{Key{"test.rename", 1}, renameOld})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUpcast(t *testing.T) {
	r := testRegistry(t)
	v1 := []byte(`{"kind":"test.rename","old":"x"}`)
	other := []byte(`{"kind":"run.end","old":"x"}`)
	tests := []struct {
		name    string
		r       *Registry
		kind    string
		version int
		in      []byte
		want    string
		err     error
	}{
		{"current version passes through", r, "test.rename", 2, v1, string(v1), nil},
		{"n-1 with upcaster", r, "test.rename", 1, v1, `{"kind":"test.rename","new":"x"}`, nil},
		{"n-1 without upcaster", r, "run.end", 1, other, string(other), nil},
		{"older than n-1", r, "test.rename", 0, v1, "", ErrUnsupportedVersion},
		{"newer than n", r, "test.rename", 3, v1, "", ErrUnsupportedVersion},
		{"negative", r, "test.rename", -1, v1, "", ErrUnsupportedVersion},
		{"default v1", Default(), "run.end", 1, other, string(other), nil},
		{"default v0", Default(), "run.end", 0, other, "", ErrUnsupportedVersion},
		{"default v2", Default(), "run.end", 2, other, string(other), nil},
		{"default v3", Default(), "run.end", 3, other, "", ErrUnsupportedVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.r.Upcast(tt.kind, tt.version, tt.in)
			if !errors.Is(err, tt.err) || (tt.err != nil && got != nil) {
				t.Fatalf("err = %v, got %q", err, got)
			}
			if tt.err == nil && string(got) != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestDefaultIsV2WithoutUpcasters(t *testing.T) {
	r := Default()
	if r.Current() != CurrentSchemaVersion || CurrentSchemaVersion != 2 || len(r.Keys()) != 0 {
		t.Fatalf("Default: current %d, keys %v", r.Current(), r.Keys())
	}
	if !r.Accepts(1) || !r.Accepts(2) || r.Accepts(0) || r.Accepts(3) {
		t.Fatal("v2 must accept versions 1 and 2 only")
	}
}

// With no upcaster, a v1 payload is ledgered as it is: every v1 wire
// fixture must then be valid v2, or v2 needs an upcaster for that kind.
func TestV1PayloadsAreValidV2(t *testing.T) {
	repo := filepath.Join("..", "..", "..")
	ex := filepath.Join(repo, "testdata", "schemas", "events")
	v2 := filepath.Join(repo, "schemas", "v2")
	n := 0
	err := filepath.WalkDir(ex, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "valid-") {
			return err
		}
		kind := filepath.Base(filepath.Dir(path))
		if kind == "audit" {
			return nil // one schema for every audit.* kind; covered by the schemas package
		}
		doc := read(t, path)
		out, err := Default().Upcast(kind, 1, doc)
		if err != nil || !bytes.Equal(out, doc) {
			t.Errorf("%s: upcast changed or failed: %v", path, err)
		}
		if err := validate(v2, kind, out); err != nil {
			t.Errorf("%s: not valid v2: %v", path, err)
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 15 {
		t.Fatalf("only %d v1 fixtures checked", n)
	}
}

func TestNewRejectsInvalidRegistries(t *testing.T) {
	fn := renameOld
	tests := []struct {
		name    string
		current int
		ups     []Upcaster
	}{
		{"current zero", 0, nil},
		{"from n-2", 3, []Upcaster{{Key{"test.rename", 1}, fn}}},
		{"from n", 2, []Upcaster{{Key{"test.rename", 2}, fn}}},
		{"from v0 at v1", 1, []Upcaster{{Key{"test.rename", 0}, fn}}},
		{"duplicate", 2, []Upcaster{{Key{"test.rename", 1}, fn}, {Key{"test.rename", 1}, fn}}},
		{"empty kind", 2, []Upcaster{{Key{"", 1}, fn}}},
		{"nil function", 2, []Upcaster{{Key{"test.rename", 1}, nil}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r, err := New(tt.current, tt.ups...); !errors.Is(err, ErrRegistry) || r != nil {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestUpcastFailuresDoNotLeak(t *testing.T) {
	errInner := errors.New("bad payload " + canary)
	tests := []struct {
		name string
		fn   Func
	}{
		{"upcaster error", func([]byte) ([]byte, error) { return nil, errInner }},
		{"invalid json", func([]byte) ([]byte, error) { return []byte(`{"kind":"test.rename",`), nil }},
		{"array", func([]byte) ([]byte, error) { return []byte(`[{"kind":"test.rename"}]`), nil }},
		{"kind changed", func([]byte) ([]byte, error) { return []byte(`{"kind":"run.end"}`), nil }},
		{"kind missing", func([]byte) ([]byte, error) { return []byte(`{"new":"` + canary + `"}`), nil }},
		{"kind not a string", func([]byte) ([]byte, error) { return []byte(`{"kind":1}`), nil }},
		{"empty", func([]byte) ([]byte, error) { return nil, nil }},
		{"kind null", func([]byte) ([]byte, error) { return []byte(`{"kind":null}`), nil }},
		// CONVENTIONS G10: exact, case-sensitive keys; no duplicates.
		{"miscased KIND carries the kind", func([]byte) ([]byte, error) { return []byte(`{"kind":"run.end","KIND":"test.rename"}`), nil }},
		{"only Kind", func([]byte) ([]byte, error) { return []byte(`{"Kind":"test.rename"}`), nil }},
		{"duplicate kind", func([]byte) ([]byte, error) { return []byte(`{"kind":"run.end","kind":"test.rename"}`), nil }},
		{"duplicate same kind", func([]byte) ([]byte, error) { return []byte(`{"kind":"test.rename","kind":"test.rename"}`), nil }},
		{"invalid utf-8", func([]byte) ([]byte, error) { return []byte("{\"kind\":\"test.rename\",\"a\":\"\xff\"}"), nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := New(2, Upcaster{Key{"test.rename", 1}, tt.fn})
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.Upcast("test.rename", 1, []byte(`{"kind":"test.rename","old":"`+canary+`"}`))
			if !errors.Is(err, ErrUpcastFailed) || got != nil {
				t.Fatalf("err = %v, got %q", err, got)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatal("error text quotes the payload")
			}
		})
	}
	r, _ := New(2, Upcaster{Key{"test.rename", 1}, tests[0].fn})
	if _, err := r.Upcast("test.rename", 1, []byte(`{}`)); !errors.Is(err, errInner) {
		t.Fatal("upcaster error is not reachable with errors.Is")
	}
}

func TestUpcastOutputIsCanonical(t *testing.T) {
	r, err := New(2, Upcaster{Key{"test.rename", 1}, func([]byte) ([]byte, error) {
		return []byte(` { "n": 1.50, "kind" : "test.rename", "s": "\u00e9" } `), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Upcast("test.rename", 1, []byte(`{"kind":"test.rename"}`))
	if err != nil || string(got) != `{"kind":"test.rename","n":1.5,"s":"é"}` {
		t.Fatalf("got %s, %v", got, err)
	}
}

// TestLedgerStoresUpcastPayloadWithOriginalVersion is the sequencer
// contract: the entry hashes the post-upcast payload but keeps the batch's
// schema_version.
func TestLedgerStoresUpcastPayloadWithOriginalVersion(t *testing.T) {
	r := testRegistry(t)
	const batchVersion = 1
	out, err := r.Upcast("test.rename", batchVersion, []byte(`{"kind":"test.rename","old":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ledger.NewPayload(out, bytes.NewReader(make([]byte, ledger.SaltSize)))
	if err != nil {
		t.Fatal(err)
	}
	h := ledger.NewHead("6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b")
	e, _, err := h.Append("test.rename", time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC), nil, batchVersion, p)
	if err != nil {
		t.Fatal(err)
	}
	if e.SchemaVersion != batchVersion || string(p.Bytes) != `{"kind":"test.rename","new":"x"}` || e.PayloadHash != p.Hash() {
		t.Fatalf("entry schema_version %d, payload %s", e.SchemaVersion, p.Bytes)
	}
}

func TestGoldenTestOnly(t *testing.T) {
	checkGolden(t, testRegistry(t), filepath.Join("testdata", "golden"), nil)
}

// TestGoldenDefault checks the upcasters this build ships against
// testdata/upcast/<kind>/v<from>/<name>.{before,after}.json at the repo
// root. Each upcaster needs at least one pair; before must validate
// against schemas/v<from>/events/<kind>.json and after against the current
// version's schema.
func TestGoldenDefault(t *testing.T) {
	repo := filepath.Join("..", "..", "..")
	checkGolden(t, Default(), filepath.Join(repo, "testdata", "upcast"), func(t *testing.T, kind string, version int, doc []byte) {
		t.Helper()
		if err := validate(filepath.Join(repo, "schemas", "v"+strconv.Itoa(version)), kind, doc); err != nil {
			t.Errorf("%s v%d: %v", kind, version, err)
		}
	})
}

// TestValidate keeps the schema check used by TestGoldenDefault honest
// while Default has no upcasters.
func TestValidate(t *testing.T) {
	repo := filepath.Join("..", "..", "..")
	ex := filepath.Join(repo, "testdata", "schemas", "events", "run.end")
	v1 := filepath.Join(repo, "schemas", "v1")
	if err := validate(v1, "run.end", read(t, filepath.Join(ex, "valid-error.json"))); err != nil {
		t.Fatal(err)
	}
	if err := validate(v1, "run.end", []byte(`{"kind":"run.end","extra":1}`)); err == nil {
		t.Fatal("accepted an invalid run.end")
	}
	if err := validate(filepath.Join(repo, "schemas", "v9"), "run.end", []byte(`{}`)); err == nil {
		t.Fatal("accepted a missing schema version")
	}
}

func checkGolden(t *testing.T, r *Registry, root string, check func(*testing.T, string, int, []byte)) {
	t.Helper()
	pairs := map[Key][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) != 3 || !strings.HasPrefix(parts[1], "v") || !strings.HasSuffix(parts[2], ".before.json") {
			if len(parts) == 3 && strings.HasSuffix(parts[2], ".after.json") {
				return nil
			}
			t.Errorf("%s: want <kind>/v<from>/<name>.before.json or .after.json", rel)
			return nil
		}
		from, err := strconv.Atoi(parts[1][1:])
		if err != nil {
			t.Errorf("%s: bad version directory", rel)
			return nil
		}
		k := Key{parts[0], from}
		pairs[k] = append(pairs[k], strings.TrimSuffix(path, ".before.json"))
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, k := range r.Keys() {
		if len(pairs[k]) == 0 {
			t.Errorf("upcaster %s v%d has no golden before/after fixtures", k.Kind, k.From)
		}
	}
	for k, names := range pairs {
		if _, ok := r.byKey[k]; !ok {
			t.Errorf("fixtures for %s v%d but no such upcaster", k.Kind, k.From)
			continue
		}
		for _, name := range names {
			before, after := read(t, name+".before.json"), read(t, name+".after.json")
			got, err := r.Upcast(k.Kind, k.From, before)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if c := canonical(t, got); c != canonical(t, after) {
				t.Errorf("%s: got %s, want %s", name, c, canonical(t, after))
			}
			if check != nil {
				check(t, k.Kind, k.From, before)
				check(t, k.Kind, r.Current(), after)
			}
		}
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func canonical(t *testing.T, doc []byte) string {
	t.Helper()
	c, err := ledger.Canonicalize(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

// validate checks doc against <schemas>/events/<kind>.json, resolving
// cross-file $refs offline.
func validate(schemas, kind string, doc []byte) error {
	c := jsonschema.NewCompiler()
	var target string
	err := filepath.WalkDir(schemas, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		s, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return err
		}
		id, _ := s.(map[string]any)["$id"].(string)
		if path == filepath.Join(schemas, "events", kind+".json") {
			target = id
		}
		return c.AddResource(id, s)
	})
	if err != nil {
		return err
	}
	if target == "" {
		return errors.New("no schema for kind")
	}
	sch, err := c.Compile(target)
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return err
	}
	return sch.Validate(v)
}
