// Package schemas embeds Memvoy's JSON schemas, one directory per schema
// version (schemas/v<N> at the repo root, the source of truth), and
// validates documents against them, so Go services check events with
// exactly the rules the SDK and tests use.
//
// go/schemas/v<N> are generated copies (go:embed cannot reach outside the
// Go module); a test fails unless each is byte-identical to its source.
package schemas

//go:generate go run ./internal/copyschemas ../../schemas/v1 v1
//go:generate go run ./internal/copyschemas ../../schemas/v2 v2

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/memvoy/memvoy/go/ledger"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

//go:embed v1 v2
var files embed.FS

// Versions are the schema versions embedded, oldest first.
var Versions = []int{1, 2}

// FS returns the embedded schemas, rooted so that "v1/defs.json" and
// "v2/defs.json" are paths.
func FS() fs.FS { return files }

// Form says which shape of a document is being validated.
type Form string

// Forms.
const (
	// Wire is an event as a producer sends it (schemas/v<N>/events).
	Wire Form = "wire"
	// Ledgered is the payload the sequencer stores (schemas/v<N>/ledger).
	Ledgered Form = "ledger"
	// Batch is the ingest envelope (schemas/v<N>/batch.json); its kind is "batch".
	Batch Form = "batch"
)

// Validation failures. Every error Validate returns wraps one of these.
var (
	// ErrUnsupportedVersion: no schemas for that schema_version.
	ErrUnsupportedVersion = errors.New("schemas: unsupported schema version")
	// ErrUnknownKind: no schema for that kind in that form.
	ErrUnknownKind = errors.New("schemas: unknown kind")
	// ErrNotJSON: the document is not a canonicalizable JSON object or
	// array (malformed, duplicate keys, invalid UTF-8 or unsafe numbers).
	ErrNotJSON = errors.New("schemas: document is not valid JSON")
	// ErrInvalid: the document does not match its schema (*ValidationError).
	ErrInvalid = errors.New("schemas: document does not match its schema")
)

// Issue is one schema violation: where (an RFC 6901 pointer into the
// document) and which keyword failed. Pointer segments that are not
// name-shaped are replaced by "*", so caller data never appears.
type Issue struct {
	Pointer string
	Keyword string
}

// ValidationError lists every violation, sorted. Its text names the form,
// kind, pointers and keywords only, never values (CONVENTIONS T4).
type ValidationError struct {
	Form   Form
	Kind   string
	Issues []Issue
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("schemas: ")
	b.WriteString(string(e.Form))
	b.WriteString(" ")
	b.WriteString(e.Kind)
	b.WriteString(" does not match its schema:")
	for i, is := range e.Issues {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(" " + is.Keyword + " at " + is.Pointer)
	}
	return b.String()
}

func (e *ValidationError) Unwrap() error { return ErrInvalid }

// ValidateWire validates a wire event of kind at schema_version version.
func ValidateWire(kind string, version int, doc []byte) error {
	return validate(Wire, kind, version, doc)
}

// ValidateLedgered validates a ledgered payload of kind.
func ValidateLedgered(kind string, version int, doc []byte) error {
	return validate(Ledgered, kind, version, doc)
}

// ValidateBatch validates an ingest batch envelope, including its events.
func ValidateBatch(version int, doc []byte) error {
	return validate(Batch, "batch", version, doc)
}

// Kinds returns the kinds a form has schemas for at version, sorted. Wire
// and Ledgered list "audit.*" kinds individually.
func Kinds(form Form, version int) ([]string, error) {
	all, err := compiled()
	if err != nil {
		return nil, err
	}
	set, ok := all[version]
	if !ok {
		return nil, ErrUnsupportedVersion
	}
	var out []string
	for k := range set[form] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func validate(form Form, kind string, version int, doc []byte) error {
	all, err := compiled()
	if err != nil {
		return err
	}
	set, ok := all[version]
	if !ok {
		return ErrUnsupportedVersion
	}
	sch, ok := set[form][kind]
	if !ok {
		return ErrUnknownKind
	}
	// CONVENTIONS G10: canonicalize first, so duplicate keys, invalid UTF-8
	// and numbers beyond 2^53 are rejected before any key is looked at.
	canon, err := ledger.Canonicalize(doc)
	if err != nil {
		return ErrNotJSON
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(canon))
	if err != nil {
		return ErrNotJSON
	}
	verr := sch.Validate(v)
	if verr == nil {
		return nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(verr, &ve) {
		return ErrInvalid
	}
	seen := map[Issue]bool{}
	collect(ve, v, seen)
	issues := make([]Issue, 0, len(seen))
	for is := range seen {
		issues = append(issues, is)
	}
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].Pointer != issues[j].Pointer {
			return issues[i].Pointer < issues[j].Pointer
		}
		return issues[i].Keyword < issues[j].Keyword
	})
	return &ValidationError{Form: form, Kind: kind, Issues: issues}
}

// collect records the violations, with the conventions of Python's
// jsonschema so both languages match the same pinned fixtures:
//   - leaves are reported, and so are failing anyOf/oneOf nodes;
//   - a false subschema (additionalProperties / unevaluatedProperties) is
//     reported at the object, so an unexpected key's name is never shown;
//   - a propertyNames failure is reported at the object, by the keyword
//     that failed (e.g. "pattern"), without the offending key;
//   - when a kind has no keyword path (e.g. "not"), the schema URL names it.
func collect(e *jsonschema.ValidationError, doc any, out map[Issue]bool) {
	if pn, names := e.ErrorKind.(*kind.PropertyNames); names {
		loc := propertyNamesLocation(doc, len(e.InstanceLocation), pn.Property)
		collectAt(e, loc, out)
		return
	}
	for _, c := range e.Causes {
		collect(c, doc, out)
	}
	switch e.ErrorKind.(type) {
	case *kind.AnyOf, *kind.OneOf, *kind.Contains: // "some branch or item must match": the node too
	default:
		if len(e.Causes) > 0 {
			return
		}
	}
	loc := e.InstanceLocation
	if _, isFalse := e.ErrorKind.(*kind.FalseSchema); isFalse && len(loc) > 0 {
		loc = loc[:len(loc)-1]
	}
	out[Issue{Pointer: pointer(loc), Keyword: keyword(e)}] = true
}

// collectAt records the leaves under e (excluding e) at the fixed location loc.
func collectAt(e *jsonschema.ValidationError, loc []string, out map[Issue]bool) {
	for _, c := range e.Causes {
		if len(c.Causes) == 0 {
			out[Issue{Pointer: pointer(loc), Keyword: keyword(c)}] = true
		}
		collectAt(c, loc, out)
	}
}

// propertyNamesLocation finds the object a propertyNames failure is about.
// santhosh-tekuri/jsonschema v6.0.3 stores that location in a slice it
// later reuses, so only its length (the depth) can be trusted: take every
// object at that depth holding the offending key, and keep the segments
// they agree on ("*" elsewhere).
func propertyNamesLocation(doc any, depth int, key string) []string {
	var found [][]string
	var walk func(v any, loc []string)
	walk = func(v any, loc []string) {
		if len(loc) > depth {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			if _, ok := t[key]; ok && len(loc) == depth {
				found = append(found, slices.Clone(loc))
			}
			for k, c := range t {
				walk(c, append(loc, k))
			}
		case []any:
			for i, c := range t {
				walk(c, append(loc, strconv.Itoa(i)))
			}
		}
	}
	walk(doc, nil)
	if len(found) == 0 {
		return slices.Repeat([]string{"*"}, depth)
	}
	loc := found[0]
	for _, f := range found[1:] {
		for i := range loc {
			if loc[i] != f[i] {
				loc[i] = "*"
			}
		}
	}
	return loc
}

func keyword(e *jsonschema.ValidationError) string {
	if _, isNot := e.ErrorKind.(*kind.Not); isNot {
		return "not"
	}
	if _, dep := e.ErrorKind.(*kind.DependentRequired); dep {
		return "dependentRequired" // its keyword path ends with the triggering property
	}
	if kp := e.ErrorKind.KeywordPath(); len(kp) > 0 {
		return kp[len(kp)-1]
	}
	if i := strings.LastIndex(e.SchemaURL, "/"); i >= 0 {
		return e.SchemaURL[i+1:]
	}
	return ""
}

// reSegment is the key_name shape (defs.json); other keys become "*".
var reSegment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

func pointer(loc []string) string {
	var b strings.Builder
	for _, tok := range loc {
		b.WriteByte('/')
		if _, err := strconv.ParseUint(tok, 10, 32); err == nil || tok == "*" || reSegment.MatchString(tok) {
			b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(tok))
		} else {
			b.WriteByte('*')
		}
	}
	return b.String()
}

// compiled builds every validator once, per schema version. Each version
// is compiled on its own; its files' $ids name the version, so no $ref
// reaches across versions.
var compiled = sync.OnceValues(func() (map[int]map[Form]map[string]*jsonschema.Schema, error) {
	out := map[int]map[Form]map[string]*jsonschema.Schema{}
	for _, v := range Versions {
		set, err := compileVersion("v" + strconv.Itoa(v))
		if err != nil {
			return nil, err
		}
		out[v] = set
	}
	return out, nil
})

func compileVersion(root string) (map[Form]map[string]*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	ids := map[string]string{} // path under root without .json -> $id
	err := fs.WalkDir(files, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(p) != ".json" {
			return err
		}
		b, err := files.ReadFile(p)
		if err != nil {
			return err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return err
		}
		m, _ := doc.(map[string]any)
		id, _ := m["$id"].(string)
		if id == "" {
			return errors.New("schemas: schema without $id")
		}
		rel := strings.TrimSuffix(strings.TrimPrefix(p, root+"/"), ".json")
		if !strings.HasSuffix(id, "/schemas/"+root+"/"+rel+".json") {
			return errors.New("schemas: " + p + ": $id does not name its version and path")
		}
		ids[rel] = id
		return c.AddResource(id, doc)
	})
	if err != nil {
		return nil, err
	}
	set := map[Form]map[string]*jsonschema.Schema{Wire: {}, Ledgered: {}, Batch: {}}
	for rel, id := range ids {
		dir, name := path.Split(rel)
		var form Form
		switch dir {
		case "events/":
			form = Wire
		case "ledger/":
			form = Ledgered
		case "":
			if name != "batch" {
				continue
			}
			form = Batch
		default:
			continue
		}
		sch, err := c.Compile(id)
		if err != nil {
			return nil, err
		}
		if name == "audit" && form != Batch {
			kinds, err := auditKinds(root + "/" + rel)
			if err != nil {
				return nil, err
			}
			for _, k := range kinds {
				set[form][k] = sch
			}
			continue
		}
		set[form][name] = sch
	}
	return set, nil
}

// auditKinds reads the audit.* kinds from an audit.json's kind enum (wire
// or ledgered): one schema covers them all (design 5.12). file is the path under FS
// without .json.
func auditKinds(file string) ([]string, error) {
	b, err := files.ReadFile(file + ".json")
	if err != nil {
		return nil, err
	}
	var s struct {
		Properties struct {
			Kind struct {
				Enum []string `json:"enum"`
			} `json:"kind"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil || len(s.Properties.Kind.Enum) == 0 {
		return nil, errors.New("schemas: audit.json has no kind enum")
	}
	return s.Properties.Kind.Enum, nil
}
