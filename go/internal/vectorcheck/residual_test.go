package vectorcheck

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/memvoy/memvoy/go/schemas"
)

// residualEntry is a vector's redacted entry: its seq, kind, payload hash
// and ledgered payload.
type residualEntry struct {
	Seq         int64           `json:"seq"`
	Kind        string          `json:"kind"`
	PayloadHash string          `json:"payload_hash"`
	Payload     json.RawMessage `json:"payload"`
}

// residualOf is R(E, C, X), the rule in the redact.residual schema's
// $comment, written from the rule (not from the platform's redact job):
// nil when E leaves no residual.
func residualOf(t *testing.T, e residualEntry, cmd string, erased []string) []byte {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		t.Fatal(err)
	}
	type ref struct {
		Seq         int64  `json:"seq"`
		Kind        string `json:"kind,omitempty"`
		PayloadHash string `json:"payload_hash"`
	}
	of := ref{e.Seq, e.Kind, e.PayloadHash}
	var replaces *ref
	body := p
	if e.Kind == "redact.residual" {
		if err := json.Unmarshal(p["of"], &of); err != nil {
			t.Fatal(err)
		}
		replaces = &ref{Seq: e.Seq, PayloadHash: e.PayloadHash}
		part := p["write"]
		if of.Kind == "memory.read" {
			part = p["read"]
		}
		if err := json.Unmarshal(part, &body); err != nil {
			t.Fatal(err)
		}
	}
	x := func(s string) bool { return slices.Contains(erased, s) }
	read := of.Kind == "memory.read"
	keys := []string{"ts", "agent", "agent_source", "run", "store", "op", "status", "model"}
	list, itemKeys := "outputs", []string{"native_id", "event", "content_hash", "fps", "attr", "native_version_ref", "labels"}
	if read {
		keys = []string{"ts", "agent", "agent_source", "run", "read_id", "store", "op", "reader", "top_k", "reranked"}
		list, itemKeys = "results", []string{"native_id", "content_hash", "rank", "score", "score_details", "blocked"}
	} else if string(body["status"]) != `"ok"` {
		return nil
	}
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := body[k]; ok {
			out[k] = v
		}
	}
	if raw, ok := body["scope"]; ok {
		var scope map[string]string
		if err := json.Unmarshal(raw, &scope); err != nil {
			t.Fatal(err)
		}
		keep := true
		for _, v := range scope {
			keep = keep && !x(v)
		}
		if keep {
			out["scope"] = raw
		}
	}
	if raw, ok := out["run"].(json.RawMessage); ok {
		var run struct{ Ref string }
		if err := json.Unmarshal(raw, &run); err != nil {
			t.Fatal(err)
		}
		if x(run.Ref) {
			delete(out, "run")
		}
	}
	var items []map[string]json.RawMessage
	if raw, ok := body[list]; ok {
		if err := json.Unmarshal(raw, &items); err != nil {
			t.Fatal(err)
		}
	}
	var kept []map[string]json.RawMessage
	for _, it := range items {
		var id string
		if err := json.Unmarshal(it["native_id"], &id); err != nil {
			t.Fatal(err)
		}
		if x(id) {
			continue
		}
		cut := map[string]json.RawMessage{}
		for _, k := range itemKeys {
			if v, ok := it[k]; ok {
				cut[k] = v
			}
		}
		kept = append(kept, cut)
	}
	if len(kept) == 0 {
		return nil
	}
	out[list] = kept
	res := map[string]any{"kind": "redact.residual", "of": of, "command_id": cmd}
	if replaces != nil {
		res["replaces"] = replaces
	}
	if read {
		res["read"] = out
	} else {
		res["write"] = out
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return mustCanon(t, raw)
}

// erasedFromResidual is X' of the $comment: what a verifier without the
// erasure's refs reads off the original body and its residual (the items
// missing from it, the scope values when it lost the scope, the run ref
// when it lost the run).
func erasedFromResidual(t *testing.T, e residualEntry, residual []byte) []string {
	t.Helper()
	var p, r map[string]json.RawMessage
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(residual, &r); err != nil {
		t.Fatal(err)
	}
	pick := func(m map[string]json.RawMessage) (map[string]json.RawMessage, string) {
		for _, k := range []string{"read", "write"} {
			if raw, ok := m[k]; ok {
				var b map[string]json.RawMessage
				if err := json.Unmarshal(raw, &b); err != nil {
					t.Fatal(err)
				}
				return b, map[string]string{"read": "results", "write": "outputs"}[k]
			}
		}
		return nil, ""
	}
	body, list := p, "outputs"
	if e.Kind == "memory.read" {
		list = "results"
	}
	if e.Kind == "redact.residual" {
		body, list = pick(p)
	}
	res, _ := pick(r)
	ids := func(m map[string]json.RawMessage) []string {
		var items []struct {
			NativeID string `json:"native_id"`
		}
		if raw, ok := m[list]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				t.Fatal(err)
			}
		}
		var out []string
		for _, it := range items {
			out = append(out, it.NativeID)
		}
		return out
	}
	kept := ids(res)
	var x []string
	for _, id := range ids(body) {
		if !slices.Contains(kept, id) {
			x = append(x, id)
		}
	}
	if raw, ok := body["scope"]; ok && res["scope"] == nil {
		var scope map[string]string
		if err := json.Unmarshal(raw, &scope); err != nil {
			t.Fatal(err)
		}
		for _, v := range scope {
			x = append(x, v)
		}
	}
	if raw, ok := body["run"]; ok && res["run"] == nil {
		var run struct{ Ref string }
		if err := json.Unmarshal(raw, &run); err != nil {
			t.Fatal(err)
		}
		x = append(x, run.Ref)
	}
	return x
}

// TestResidual recomputes every residual vector from its entry, command
// and erased refs, checks it is canonical and valid, that none of the
// erased refs survive, and that a verifier without the erased refs gets the
// same bytes (X').
func TestResidual(t *testing.T) {
	var v struct {
		Cases []struct {
			Name      string
			Entry     residualEntry
			CommandID string `json:"command_id"`
			Erased    []string
			Residual  *string
		}
	}
	load(t, "residual", &v)
	if len(v.Cases) < 5 {
		t.Fatal("no residual cases")
	}
	for _, c := range v.Cases {
		if err := schemas.ValidateLedgered(c.Entry.Kind, 2, c.Entry.Payload); err != nil {
			t.Errorf("%s: entry payload: %v", c.Name, err)
		}
		got := residualOf(t, c.Entry, c.CommandID, c.Erased)
		if c.Residual == nil {
			if got != nil {
				t.Errorf("%s: residual %s, want none", c.Name, got)
			}
			continue
		}
		want := []byte(*c.Residual)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: residual\n got %s\nwant %s", c.Name, got, want)
		}
		if !bytes.Equal(mustCanon(t, want), want) {
			t.Errorf("%s: residual not canonical", c.Name)
		}
		if err := schemas.ValidateLedgered("redact.residual", 2, want); err != nil {
			t.Errorf("%s: residual: %v", c.Name, err)
		}
		for _, r := range c.Erased {
			if bytes.Contains(want, []byte(r)) {
				t.Errorf("%s: residual keeps erased ref %s", c.Name, r)
			}
		}
		if again := residualOf(t, c.Entry, c.CommandID, erasedFromResidual(t, c.Entry, want)); !bytes.Equal(again, want) {
			t.Errorf("%s: residual from X'\n got %s\nwant %s", c.Name, again, want)
		}
	}
}
