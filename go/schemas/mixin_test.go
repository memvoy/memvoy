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

// walkSchemas calls f for every object node of every schema under v1, with
// its file and JSON pointer.
func walkSchemas(t *testing.T, fsys fs.FS, f func(file, ptr string, node map[string]any)) {
	t.Helper()
	err := fs.WalkDir(fsys, "v1", func(p string, d fs.DirEntry, err error) error {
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

// mixinProblems returns where the mixin rules are broken:
//   - x-memvoy-mixin appears only at v1/defs.json#/$defs/common;
//   - every node that $refs defs common sets unevaluatedProperties: false
//     and properties.kind with a const, so the mixin is always closed and
//     every event names exactly one kind.
func mixinProblems(t *testing.T, fsys fs.FS) []string {
	t.Helper()
	var bad []string
	walkSchemas(t, fsys, func(file, ptr string, n map[string]any) {
		if _, ok := n["x-memvoy-mixin"]; ok && (file != "v1/defs.json" || ptr != "/$defs/common") {
			bad = append(bad, file+"#"+ptr+": x-memvoy-mixin outside defs common")
		}
		ref, _ := n["$ref"].(string)
		if !strings.HasSuffix(ref, "defs.json#/$defs/common") && !(file == "v1/defs.json" && ref == "#/$defs/common") {
			return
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
	refs := 0
	walkSchemas(t, FS(), func(_, _ string, n map[string]any) {
		if ref, _ := n["$ref"].(string); strings.HasSuffix(ref, "defs.json#/$defs/common") {
			refs++
		}
	})
	if refs != 22 { // 11 wire event kinds and their 11 ledgered forms
		t.Fatalf("%d schemas ref defs common, want 22", refs)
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
