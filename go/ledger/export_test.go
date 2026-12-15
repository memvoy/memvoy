package ledger

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

func TestFastCanonicalMatchesGeneric(t *testing.T) {
	src := rand.NewChaCha8([32]byte{3})
	rng := rand.New(src)
	kinds := []string{"gap", "memory.write", "audit.view_content", "ledger.key_rotate"}
	for i := 0; i < 500; i++ {
		var refs []string
		for j := 0; j < rng.IntN(4); j++ {
			refs = append(refs, fmt.Sprintf("01JF3Q8M2N4P6R8T0V2X4Z%04d", rng.IntN(10000)))
		}
		e := Entry{Alg: AlgSHA256, At: FormatAt(t0.Add(time.Duration(rng.Int64N(1e15)))), Kind: kinds[rng.IntN(len(kinds))],
			Refs: SortRefs(refs), SchemaVersion: 1 + rng.IntN(5), Seq: 1 + rng.Uint64N(MaxSafeInteger), Tenant: tenant, V: 1}
		src.Read(e.PayloadHash[:])
		src.Read(e.PrevHash[:])
		fast, err := e.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		generic, err := CanonicalizeValue(&e)
		if err != nil || !bytes.Equal(fast, generic) {
			t.Fatalf("entry fast path differs:\n fast    %s\n generic %s", fast, generic)
		}
		var h Hash
		src.Read(h[:])
		p := Payload{Salt: make([]byte, SaltSize), Bytes: []byte(`{"a":1}`)}
		src.Read(p.Salt)
		for _, l := range []ExportLine{{Entry: e, EntryHash: h, Payload: &p}, {Entry: e, EntryHash: h, RedactedBy: "01JF4B7Q2W8C1N3P5R7T9V0X2Z"}} {
			fastLine, err := MarshalExportLine(l)
			if err != nil {
				t.Fatal(err)
			}
			w := exportWire{Entry: exportEntry{Entry: l.Entry, EntryHash: l.EntryHash}, RedactedBy: l.RedactedBy}
			if l.Payload != nil {
				s, b := encodeStd(l.Payload.Salt), encodeStd(l.Payload.Bytes)
				w.Salt, w.Payload = &s, &b
			}
			genericLine, err := CanonicalizeValue(w)
			if err != nil || !bytes.Equal(fastLine, genericLine) {
				t.Fatalf("line fast path differs:\n fast    %s\n generic %s", fastLine, genericLine)
			}
		}
	}
}

func sampleLine(t *testing.T) []byte {
	t.Helper()
	_, es, hs, ps := appendN(t, 1)
	b, err := MarshalExportLine(ExportLine{Entry: es[0], EntryHash: hs[0], Payload: &ps[0]})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExportLineRoundTrip(t *testing.T) {
	b := sampleLine(t)
	l, err := UnmarshalExportLine(b)
	if err != nil {
		t.Fatal(err)
	}
	again, err := MarshalExportLine(l)
	if err != nil || !bytes.Equal(again, b) {
		t.Fatalf("round trip differs: %v", err)
	}
	red, err := MarshalExportLine(ExportLine{Entry: l.Entry, EntryHash: l.EntryHash, RedactedBy: "01JF4B7Q2W8C1N3P5R7T9V0X2Z"})
	if err != nil {
		t.Fatal(err)
	}
	if rl, err := UnmarshalExportLine(red); err != nil || rl.Payload != nil || rl.RedactedBy == "" {
		t.Fatalf("redacted line: %+v %v", rl, err)
	}
}

func TestExportLineRejects(t *testing.T) {
	b := sampleLine(t)
	rep := func(old, new string) []byte { return bytes.Replace(b, []byte(old), []byte(new), 1) }
	tests := []struct {
		name string
		line []byte
		want error
	}{
		{"key in other case", rep(`"kind":`, `"Kind":`), ErrLineNotCanonical},
		{"unknown key", rep(`{"entry":`, `{"extra":1,"entry":`), ErrLineNotCanonical},
		{"duplicate key", rep(`"v":1}`, `"v":1,"v":1}`), ErrLineNotCanonical},
		{"whitespace", rep(`"entry":`, `"entry": `), ErrLineNotCanonical},
		{"half redacted", rep(`"salt":"`, `"redacted_by":"01JF4B7Q2W8C1N3P5R7T9V0X2Z","salt":"`), ErrLineRedaction},
		{"salt removed, payload kept", rep(`"salt":"`, `"salt":null,"x":"`), ErrLineRedaction},
		{"not json", []byte(`{`), ErrLineMalformed},
		{"invalid entry", rep(`"alg":"sha256"`, `"alg":"md5"`), ErrLineMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := UnmarshalExportLine(tt.line); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
	// Base64 whose unused trailing bits are set decodes to the same bytes with
	// a lenient decoder; the strict decoder must refuse it.
	l, _ := UnmarshalExportLine(b)
	s := encodeStd(l.Payload.Salt) // 44 chars, one '=': the last data char carries 2 unused bits
	if s[42] != 'A' && s[42] != 'Q' && s[42] != 'g' && s[42] != 'w' {
		t.Skip("salt's last data char already has its unused bits set")
	}
	alt := []byte(s)
	alt[42]++
	if _, err := UnmarshalExportLine(bytes.Replace(b, []byte(s), alt, 1)); err == nil {
		t.Fatal("accepted non-canonical base64")
	}
	if _, err := MarshalExportLine(ExportLine{Entry: Entry{}, EntryHash: Hash{}}); err == nil {
		t.Fatal("marshalled an invalid entry")
	}
}
