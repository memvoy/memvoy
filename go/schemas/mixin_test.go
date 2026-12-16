package schemas

import (
	"encoding/json"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// walkSchemas calls f for every object node of every schema, in every
// version directory, with its file and JSON pointer.
func walkSchemas(t *testing.T, fsys fs.FS, f func(file, ptr string, node map[string]any)) {
	t.Helper()
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(p) != ".json" {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		var doc any
		if err := json.Unmarshal(b, &doc); err != nil {
			return err
		}
		var walk func(v any, ptr string)
		walk = func(v any, ptr string) {
			switch n := v.(type) {
			case map[string]any:
				f(p, ptr, n)
				for k, c := range n {
					walk(c, ptr+"/"+k)
				}
			case []any:
				for i, c := range n {
					walk(c, ptr+"/"+strconv.Itoa(i))
				}
			}
		}
		walk(doc, "")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// mixins are the two mixins: common for wire events, ledger_common for
// their ledgered forms (it adds agent_source "token", which the wire must
// never accept).
var mixins = map[string]string{"common": "events/", "ledger_common": "ledger/"}

// inVersion is file's path under its version directory: "v2/events/x.json"
// gives "events/x.json".
func inVersion(file string) string {
	_, rest, _ := strings.Cut(file, "/")
	return rest
}

// mixinOf returns the mixin a $ref names, or "".
func mixinOf(file, ref string) string {
	for m := range mixins {
		if strings.HasSuffix(ref, "defs.json#/$defs/"+m) || (inVersion(file) == "defs.json" && ref == "#/$defs/"+m) {
			return m
		}
	}
	return ""
}

// mixinProblems returns where the mixin rules are broken:
//   - x-memvoy-mixin appears only at v<N>/defs.json#/$defs/common and
//     #/$defs/ledger_common;
//   - every node that $refs a mixin sets unevaluatedProperties: false
//     and properties.kind with a const, so the mixin is always closed and
//     every event names exactly one kind;
//   - wire event schemas ref only common, ledgered ones only ledger_common.
func mixinProblems(t *testing.T, fsys fs.FS) []string {
	t.Helper()
	var bad []string
	walkSchemas(t, fsys, func(file, ptr string, n map[string]any) {
		if _, ok := n["x-memvoy-mixin"]; ok && (inVersion(file) != "defs.json" || mixins[strings.TrimPrefix(ptr, "/$defs/")] == "") {
			bad = append(bad, file+"#"+ptr+": x-memvoy-mixin outside defs common and ledger_common")
		}
		ref, _ := n["$ref"].(string)
		m := mixinOf(file, ref)
		if m == "" {
			return
		}
		for other, dir := range mixins {
			if other != m && strings.HasPrefix(inVersion(file), dir) {
				bad = append(bad, file+"#"+ptr+": refs defs "+m+", want "+other)
			}
		}
		if n["unevaluatedProperties"] != false {
			bad = append(bad, file+"#"+ptr+": refs common without unevaluatedProperties: false")
		}
		props, _ := n["properties"].(map[string]any)
		kind, _ := props["kind"].(map[string]any)
		if _, ok := kind["const"]; !ok {
			bad = append(bad, file+"#"+ptr+": refs common without properties.kind const")
		}
	})
	slices.Sort(bad)
	return bad
}

func TestMixinRules(t *testing.T) {
	if bad := mixinProblems(t, FS()); len(bad) > 0 {
		t.Fatal(strings.Join(bad, "\n"))
	}
	refs := map[string]int{}
	walkSchemas(t, FS(), func(file, _ string, n map[string]any) {
		ref, _ := n["$ref"].(string)
		if m := mixinOf(file, ref); m != "" {
			refs[m]++
		}
	})
	// 11 wire event kinds and their 11 ledgered forms, in every version.
	if n := 11 * len(Versions); refs["common"] != n || refs["ledger_common"] != n {
		t.Fatalf("mixin refs %v, want %d each", refs, n)
	}
}

// ledger_common is common with agent_source widened by "token", and
// nothing else: a field added to one must be added to the other.
func TestLedgerCommonMatchesCommon(t *testing.T) {
	for _, v := range Versions {
		t.Run("v"+strconv.Itoa(v), func(t *testing.T) { ledgerCommonMatchesCommon(t, "v"+strconv.Itoa(v)+"/defs.json") })
	}
}

func ledgerCommonMatchesCommon(t *testing.T, file string) {
	b, err := fs.ReadFile(FS(), file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Defs map[string]map[string]any `json:"$defs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	strip := func(m map[string]any) string {
		c := map[string]any{}
		for k, v := range m {
			if k != "description" && k != "$comment" {
				c[k] = v
			}
		}
		props := map[string]any{}
		for k, v := range c["properties"].(map[string]any) {
			props[k] = v
		}
		props["agent_source"] = "*"
		c["properties"] = props
		out, _ := json.Marshal(c)
		return string(out)
	}
	if a, l := strip(doc.Defs["common"]), strip(doc.Defs["ledger_common"]); a != l {
		t.Fatalf("common and ledger_common differ:\n%s\n%s", a, l)
	}
	wire, _ := json.Marshal(doc.Defs["agent_source"]["enum"])
	ledgered, _ := json.Marshal(doc.Defs["ledger_agent_source"]["enum"])
	if string(ledgered) != strings.TrimSuffix(string(wire), "]")+`,"token"]` {
		t.Fatalf("ledger_agent_source %s is not agent_source %s plus token", ledgered, wire)
	}
	lc := doc.Defs["ledger_common"]["properties"].(map[string]any)["agent_source"].(map[string]any)["$ref"]
	if lc != "#/$defs/ledger_agent_source" {
		t.Fatalf("ledger_common agent_source refs %v", lc)
	}
}

func TestMixinRulesCatchViolations(t *testing.T) {
	const ref = `"$ref": "../defs.json#/$defs/common"`
	tests := []struct{ name, file, doc string }{
		{"mixin elsewhere", "v1/events/x.json", `{"type": "object", "x-memvoy-mixin": true, "additionalProperties": false}`},
		{"mixin elsewhere in defs", "v1/defs.json", `{"$defs": {"other": {"x-memvoy-mixin": true}}}`},
		{"no unevaluatedProperties", "v1/events/x.json", `{` + ref + `, "properties": {"kind": {"const": "x"}}}`},
		{"unevaluatedProperties true", "v1/events/x.json", `{` + ref + `, "unevaluatedProperties": true, "properties": {"kind": {"const": "x"}}}`},
		{"additionalProperties instead", "v1/events/x.json", `{` + ref + `, "additionalProperties": false, "properties": {"kind": {"const": "x"}}}`},
		{"no kind", "v1/events/x.json", `{` + ref + `, "unevaluatedProperties": false, "properties": {}}`},
		{"kind enum, not const", "v1/events/x.json", `{` + ref + `, "unevaluatedProperties": false, "properties": {"kind": {"enum": ["x", "y"]}}}`},
		{"ledger mixin on the wire", "v1/events/x.json", `{"$ref": "../defs.json#/$defs/ledger_common", "unevaluatedProperties": false, "properties": {"kind": {"const": "x"}}}`},
		{"wire mixin in the ledger", "v1/ledger/x.json", `{` + ref + `, "unevaluatedProperties": false, "properties": {"kind": {"const": "x"}}}`},
		{"ledger mixin on the wire in v2", "v2/events/x.json", `{"$ref": "../defs.json#/$defs/ledger_common", "unevaluatedProperties": false, "properties": {"kind": {"const": "x"}}}`},
		{"mixin elsewhere in v2 defs", "v2/defs.json", `{"$defs": {"other": {"x-memvoy-mixin": true}}}`},
		{"nested ref", "v1/events/x.json", `{"type": "object", "properties": {"e": {` + ref + `, "properties": {"kind": {"const": "x"}}}}, "additionalProperties": false}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := fstest.MapFS{tt.file: {Data: []byte(tt.doc)}}
			if len(mixinProblems(t, fsys)) == 0 {
				t.Fatal("violation not caught")
			}
		})
	}
	ok := fstest.MapFS{"v1/events/x.json": {Data: []byte(`{` + ref + `, "unevaluatedProperties": false, "properties": {"kind": {"const": "x"}}}`)}}
	if bad := mixinProblems(t, ok); len(bad) > 0 {
		t.Fatalf("good schema flagged: %v", bad)
	}
}
