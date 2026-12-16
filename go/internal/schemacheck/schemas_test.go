package schemacheck

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

var (
	repo     = filepath.Join("..", "..", "..")
	examples = filepath.Join(repo, "testdata", "schemas")
	// examplesV2 holds the fixtures only schema v2 has.
	examplesV2 = filepath.Join(repo, "testdata", "schemas-v2")
)

// fixtureSets: the shared fixtures hold in every version; the v2 ones in v2.
var fixtureSets = []struct {
	root     string
	versions []int
	atLeast  int
}{
	{examples, []int{1, 2}, 50},
	{examplesV2, []int{2}, 4},
}

func readJSON(t *testing.T, path string) any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return v
}

// compiler registers every schema of a version under its $id so cross-file
// $refs resolve offline.
func compiler(t *testing.T, version int) (*jsonschema.Compiler, map[string]string) {
	t.Helper()
	schemas := filepath.Join(repo, "schemas", "v"+strconv.Itoa(version))
	c := jsonschema.NewCompiler()
	ids := map[string]string{}
	err := filepath.WalkDir(schemas, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		doc := readJSON(t, p)
		id := doc.(map[string]any)["$id"].(string)
		rel, _ := filepath.Rel(schemas, p)
		ids[strings.TrimSuffix(filepath.ToSlash(rel), ".json")] = id
		return c.AddResource(id, doc)
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, ids
}

func jsonPath(loc []string) string {
	var b strings.Builder
	b.WriteString("$")
	for _, tok := range loc {
		if _, err := strconv.Atoi(tok); err == nil {
			b.WriteString("[" + tok + "]")
		} else {
			b.WriteString("." + tok)
		}
	}
	return b.String()
}

// collect records (instance path, keyword) for every error in the tree, using
// the conventions of Python's jsonschema so the two languages can be compared
// against the same pinned expectations:
//   - a false subschema (additionalProperties / unevaluatedProperties) is
//     reported at the object, named by the keyword that holds it;
//   - errors under propertyNames are reported at the object being checked;
//   - when the kind has no keyword path (e.g. "not"), the schema URL names it;
//   - dependentRequired is named by its keyword, not by the triggering property.
func collect(e *jsonschema.ValidationError, parent []string, inNames bool, out map[string]bool) {
	loc := e.InstanceLocation
	if inNames {
		loc = parent
	}
	kw := ""
	if _, isNot := e.ErrorKind.(*kind.Not); isNot {
		kw = "not"
	} else if kp := e.ErrorKind.KeywordPath(); len(kp) > 0 {
		kw = kp[len(kp)-1]
		if _, dep := e.ErrorKind.(*kind.DependentRequired); dep {
			kw = "dependentRequired" // the library appends the triggering property
		}
	} else if i := strings.LastIndex(e.SchemaURL, "/"); i >= 0 {
		kw = e.SchemaURL[i+1:]
	}
	if _, isFalse := e.ErrorKind.(*kind.FalseSchema); isFalse && len(loc) > 0 {
		loc = loc[:len(loc)-1]
	}
	if kw != "" {
		out[jsonPath(loc)+" "+kw] = true
		if inNames {
			// The library's instance location under propertyNames is not stable
			// (shared slice), so only the keyword is compared there.
			out["* "+kw] = true
		}
	}
	_, names := e.ErrorKind.(*kind.PropertyNames)
	for _, c := range e.Causes {
		collect(c, e.InstanceLocation, inNames || names, out)
	}
}

func TestFixtures(t *testing.T) {
	for _, set := range fixtureSets {
		for _, v := range set.versions {
			t.Run(filepath.Base(set.root)+"/v"+strconv.Itoa(v), func(t *testing.T) {
				fixturesHold(t, set.root, v, set.atLeast)
			})
		}
	}
}

func fixturesHold(t *testing.T, examples string, version, atLeast int) {
	c, ids := compiler(t, version)
	raw, err := os.ReadFile(filepath.Join(examples, "invalid-expected.json"))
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
	compiled := map[string]*jsonschema.Schema{}
	seen := 0
	err = filepath.WalkDir(examples, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Dir(p) == examples {
			return err
		}
		rel, _ := filepath.Rel(examples, p)
		rel = filepath.ToSlash(rel)
		schema := filepath.ToSlash(filepath.Dir(rel))
		t.Run(rel, func(t *testing.T) {
			sch, ok := compiled[schema]
			if !ok {
				id, ok := ids[schema]
				if !ok {
					t.Fatalf("no schema %s", schema)
				}
				var err error
				if sch, err = c.Compile(id); err != nil {
					t.Fatal(err)
				}
				compiled[schema] = sch
			}
			verr := sch.Validate(readJSON(t, p))
			if strings.HasPrefix(d.Name(), "valid-") {
				if verr != nil {
					t.Fatalf("rejected: %v", verr)
				}
				return
			}
			want, ok := expected[rel]
			if !ok {
				t.Fatal("invalid fixture missing from invalid-expected.json")
			}
			ve, ok := verr.(*jsonschema.ValidationError)
			if !ok {
				t.Fatalf("accepted (err=%v)", verr)
			}
			got := map[string]bool{}
			collect(ve, nil, false, got)
			if key := want.JSONPath + " " + want.Validator; !got[key] && !got["* "+want.Validator] {
				keys := make([]string, 0, len(got))
				for k := range got {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				t.Fatalf("want %q among %v", key, keys)
			}
		})
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < atLeast {
		t.Fatalf("only %d fixtures found", seen)
	}
}
