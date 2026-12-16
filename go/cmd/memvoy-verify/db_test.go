package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/memvoy/memvoy/go/internal/testledger"
	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/anchor"
)

// The tables --db reads, copied from memvoy-platform's
// go/internal/migrate/sql/0001_init.sql (ledger_entry, ledger_payload,
// checkpoint, ledger_head) without partitions and indexes, which the reads
// do not depend on. A change there that --db reads must be made here too.
const testSchema = `CREATE SCHEMA memvoy;
CREATE TABLE memvoy.ledger_entry (
  tenant_id uuid NOT NULL, seq bigint NOT NULL CHECK (seq >= 0), at timestamptz NOT NULL,
  v smallint NOT NULL DEFAULT 1, alg text NOT NULL DEFAULT 'sha256', kind text NOT NULL,
  refs text[] NOT NULL DEFAULT '{}',
  payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
  prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  entry_hash bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
  schema_version smallint NOT NULL, PRIMARY KEY (tenant_id, seq, at));
CREATE TABLE memvoy.ledger_payload (
  tenant_id uuid NOT NULL, payload_hash bytea NOT NULL, at timestamptz NOT NULL,
  salt bytea, payload bytea, redacted_by text, redacted_at timestamptz,
  PRIMARY KEY (tenant_id, payload_hash, at));
CREATE TABLE memvoy.checkpoint (
  tenant_id uuid NOT NULL, tree_size bigint NOT NULL, merkle_root bytea NOT NULL, head_hash bytea NOT NULL,
  compact_range bytea[] NOT NULL, note text NOT NULL, key_id text NOT NULL, signed_at timestamptz NOT NULL,
  anchored_at timestamptz, anchor_uri text, PRIMARY KEY (tenant_id, tree_size));
CREATE TABLE memvoy.ledger_head (
  tenant_id uuid PRIMARY KEY, next_seq bigint NOT NULL, head_hash bytea NOT NULL,
  compact_range bytea[] NOT NULL, updated_at timestamptz NOT NULL);`

// testDB creates a scratch database with the ledger tables and returns its
// connection string. It needs MEMVOY_TEST_PG_DSN (a login that may create
// databases); without it the test is skipped, except in CI, where the go
// job provides Postgres and a skip would hide an untested verifier path.
func testDB(t *testing.T) (string, *pgx.Conn) {
	t.Helper()
	admin := os.Getenv("MEMVOY_TEST_PG_DSN")
	if admin == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("MEMVOY_TEST_PG_DSN not set in CI")
		}
		t.Skip("MEMVOY_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	ac, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "memvoy_verify_" + hex.EncodeToString(b)
	if _, err := ac.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ac.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = ac.Close(context.Background())
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	dsn := u.String()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	if _, err := c.Exec(ctx, testSchema); err != nil {
		t.Fatal(err)
	}
	return dsn, c
}

// load stores a generated ledger as the platform does: entry and payload
// rows, the checkpoint notes, and ledger_head.
func load(t *testing.T, c *pgx.Conn, l *testledger.Ledger) []ledger.ExportLine {
	t.Helper()
	ctx := context.Background()
	var lines []ledger.ExportLine
	b := &pgx.Batch{}
	head := ledger.NewHead(testledger.Tenant)
	for _, raw := range bytes.Split(bytes.TrimSuffix(l.Export, []byte("\n")), []byte("\n")) {
		x, err := ledger.UnmarshalExportLine(raw)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, x)
		at, err := time.Parse(ledger.AtLayout, x.Entry.At)
		if err != nil {
			t.Fatal(err)
		}
		e := x.Entry
		b.Queue(`INSERT INTO memvoy.ledger_entry (tenant_id, seq, at, v, alg, kind, refs, payload_hash, prev_hash, entry_hash, schema_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`, e.Tenant, int64(e.Seq), at, e.V, e.Alg, e.Kind, e.Refs,
			e.PayloadHash[:], e.PrevHash[:], x.EntryHash[:], e.SchemaVersion)
		var salt, payload []byte
		var by *string
		if x.Payload != nil {
			salt, payload = x.Payload.Salt, x.Payload.Bytes
		} else {
			by = &x.RedactedBy
		}
		b.Queue(`INSERT INTO memvoy.ledger_payload (tenant_id, payload_hash, at, salt, payload, redacted_by)
VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, e.Tenant, e.PayloadHash[:], at, salt, payload, by)
		head.Range.Append(x.EntryHash)
		head.Hash = x.EntryHash
		head.NextSeq++
	}
	for _, n := range l.Checkpoints {
		size, ok := noteSize(n)
		if !ok {
			t.Fatal("unreadable checkpoint")
		}
		b.Queue(`INSERT INTO memvoy.checkpoint (tenant_id, tree_size, merkle_root, head_hash, compact_range, note, key_id, signed_at)
VALUES ($1, $2, '\x00', '\x00', '{}', $3, $4, now())`, testledger.Tenant, int64(size), string(n), testledger.KeyName)
	}
	st := head.State()
	b.Queue(`INSERT INTO memvoy.ledger_head (tenant_id, next_seq, head_hash, compact_range, updated_at)
VALUES ($1, $2, $3, $4, now())`, testledger.Tenant, int64(st.NextSeq), st.HeadHash, st.CompactRange)
	if err := c.SendBatch(ctx, b).Close(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// dbCase is one --db scenario on a fresh database holding a generated
// 201-entry ledger (a redaction at seq 50, attested at seq 200) with
// checkpoints at 100, 150 and 201.
type dbCase struct {
	name   string
	plain  bool     // load the ledger without redactions instead
	tamper []string // SQL run before the CLI
	args   func(dsn string) []string
	code   int
	stdout []string
	absent string // must not be in stdout
	stderr string
}

func TestDB(t *testing.T) {
	if os.Getenv("MEMVOY_TEST_PG_DSN") == "" && os.Getenv("CI") == "" {
		t.Skip("MEMVOY_TEST_PG_DSN not set")
	}
	l, err := testledger.Generate(200, []int{100, 150, 201}, map[int]bool{50: true}) // + 1 ledger.redact entry
	if err != nil {
		t.Fatal(err)
	}
	// Without redactions, a rollback leaves no unattested redaction behind.
	plain, err := testledger.Generate(201, []int{100, 150, 201}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain.VerifierKey != l.VerifierKey {
		t.Fatal("the generated ledgers use different keys")
	}
	linesOf := func(l *testledger.Ledger) []ledger.ExportLine {
		var lines []ledger.ExportLine
		for _, raw := range bytes.Split(bytes.TrimSuffix(l.Export, []byte("\n")), []byte("\n")) {
			x, err := ledger.UnmarshalExportLine(raw)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, x)
		}
		return lines
	}
	lines, plainLines := linesOf(l), linesOf(plain)
	rangeAt := func(n int) []byte {
		var r ledger.CompactRange
		for _, x := range lines[:n] {
			r.Append(x.EntryHash)
		}
		return anchor.MarshalRange(r)
	}
	key := []string{"--key", l.VerifierKey, "--origin", testledger.Origin}
	db := func(extra ...string) func(string) []string {
		return func(dsn string) []string { return append(append(append([]string{}, key...), extra...), "--db", dsn) }
	}
	cp100, cp201 := write(t, "100.note", l.Checkpoints[0]), write(t, "201.note", l.Checkpoints[2])
	from100 := []string{"--from-checkpoint", cp100, "--range", write(t, "100.range", rangeAt(100))}
	ph := func(seq int) string { return `'\x` + hex.EncodeToString(lines[seq].Entry.PayloadHash[:]) + `'` }
	// Rolls the database back to its first n entries, as whoever controls
	// it could: entries, checkpoints past n, and ledger_head rewritten.
	rollback := func(n int) []string {
		lines := plainLines
		x := lines[n-1]
		var r ledger.CompactRange
		for _, y := range lines[:n] {
			r.Append(y.EntryHash)
		}
		hs := make([]string, 0, len(r.Hashes()))
		for _, h := range r.Hashes() {
			hs = append(hs, `'\x`+hex.EncodeToString(h[:])+`'::bytea`)
		}
		return []string{
			"DELETE FROM memvoy.ledger_entry WHERE seq >= " + itoa(n),
			"DELETE FROM memvoy.checkpoint WHERE tree_size > " + itoa(n),
			"UPDATE memvoy.ledger_head SET next_seq = " + itoa(n) + `, head_hash = '\x` + hex.EncodeToString(x.EntryHash[:]) +
				"', compact_range = ARRAY[" + strings.Join(hs, ",") + "]",
		}
	}
	// A note of this log at size 120 signed by a key nobody trusts.
	other, err := testledger.NewKey("other", 7)
	if err != nil {
		t.Fatal(err)
	}
	ob := testledger.NewBuilder()
	if err := ob.Fill(120); err != nil {
		t.Fatal(err)
	}
	otherNote, err := ob.Sign(other, ob.Clock())
	if err != nil {
		t.Fatal(err)
	}
	noteDB := "NOTE entries 0..200 are signed only by checkpoints stored in the database"
	cases := []dbCase{
		{name: "ok", args: db(), code: exitOK,
			stdout: []string{"OK entries=201 signed_through=201 ", "REDACTED entry seq=50 by " + testledger.RedactCommand, noteDB}},
		{name: "ok with the latest anchored checkpoint: no note", args: db("--checkpoint", cp201), code: exitOK,
			stdout: []string{"OK entries=201 signed_through=201 "}, absent: "NOTE"},
		{name: "ok from checkpoint", args: db(from100...), code: exitOK,
			stdout: []string{"OK from=100 entries=201 signed_through=201 ", "NOTE entries 100..200 are signed only by checkpoints stored in the database"}},

		// Rolled back to a signed prefix: verify cannot tell from the
		// database alone, and says so; a pinned later checkpoint catches it.
		{name: "rollback to a signed prefix", plain: true, tamper: rollback(150), args: db(), code: exitOK,
			stdout: []string{"OK entries=150 signed_through=150 ", "NOTE entries 0..149 are signed only by checkpoints stored in the database"}},
		{name: "rollback with pinned checkpoint", plain: true, tamper: rollback(150), args: db("--checkpoint", write(t, "plain201.note", plain.Checkpoints[2])), code: exitFailed,
			stdout: []string{"FAIL checkpoint tree_size=201: export ends at 150 entries"}, stderr: "export_truncated"},

		{name: "no key", args: func(dsn string) []string { return []string{"--origin", testledger.Origin, "--db", dsn} }, code: exitUsage, stderr: "usage_error"},
		{name: "no origin", args: func(dsn string) []string { return []string{"--key", l.VerifierKey, "--db", dsn} }, code: exitUsage, stderr: "usage_error"},
		{name: "db and export", args: func(dsn string) []string { return append(db()(dsn), "export.jsonl") }, code: exitUsage, stderr: "usage:"},
		{name: "db and segments", args: db("--segments", "."), code: exitUsage, stderr: "usage:"},
		{name: "unreadable dsn", args: func(string) []string { return append(key, "--db", "postgres://u:ledgertestpw@[::1") }, code: exitUsage,
			stdout: []string{"ERROR unreadable --db connection string"}, stderr: "usage_error"},
		{name: "unreachable", args: func(string) []string {
			return append(key, "--db", "postgres://u:ledgertestpw@127.0.0.1:1/x?sslmode=disable&connect_timeout=2")
		}, code: exitUsage, stdout: []string{"ERROR database: cannot connect (server unreachable"}, stderr: "io_error"},
		{name: "wrong password", args: func(dsn string) []string { return append(key, "--db", withPassword(t, dsn, "ledgertestpw-wrong")) }, code: exitUsage,
			stdout: []string{"ERROR database: cannot connect: SQLSTATE 28P01"}, stderr: "io_error"},
		{name: "empty tenant", args: func(dsn string) []string {
			other := strings.Replace(testledger.Origin, testledger.Tenant, "7f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b", 1)
			return []string{"--key", l.VerifierKey, "--origin", other, "--db", dsn}
		}, code: exitIncomplete, stdout: []string{"EMPTY the database holds no entries for this tenant memvoy.local/"}, stderr: "empty_database"},
		{name: "entries gone, checkpoints kept", tamper: []string{"DELETE FROM memvoy.ledger_entry"}, args: db(), code: exitFailed,
			stdout: []string{"FAIL checkpoint tree_size=201: the database holds no entries"}, stderr: "export_truncated"},

		// Tampered rows fail as they would in an export.
		{name: "payload changed", tamper: []string{`UPDATE memvoy.ledger_payload SET payload = payload || '\x20'::bytea WHERE payload_hash = ` + ph(123)},
			args: db(), code: exitFailed, stdout: []string{"FAIL entry seq=123"}, stderr: "payload_changed"},
		{name: "middle entry deleted", tamper: []string{"DELETE FROM memvoy.ledger_entry WHERE seq = 77"}, args: db(), code: exitFailed,
			stdout: []string{"FAIL entry seq=77"}, stderr: "missing_entry"},
		{name: "entry hash changed", tamper: []string{`UPDATE memvoy.ledger_entry SET entry_hash = '\x` + strings.Repeat("ab", 32) + `' WHERE seq = 90`},
			args: db(), code: exitFailed, stdout: []string{"FAIL entry seq=90"}, stderr: "entry_changed"},
		{name: "duplicate seq", tamper: []string{`INSERT INTO memvoy.ledger_entry SELECT tenant_id, seq, at + interval '1 ms', v, alg, kind, refs, payload_hash, prev_hash, entry_hash, schema_version FROM memvoy.ledger_entry WHERE seq = 60`},
			args: db(), code: exitFailed, stdout: []string{"FAIL entry seq="}, stderr: ""},
		{name: "null ref", tamper: []string{"UPDATE memvoy.ledger_entry SET refs = ARRAY[NULL]::text[] WHERE seq = 30"}, args: db(), code: exitFailed,
			stdout: []string{"FAIL entry seq=30"}, stderr: "entry_changed"},
		{name: "head ahead", tamper: []string{"UPDATE memvoy.ledger_head SET next_seq = next_seq + 1"}, args: db(), code: exitFailed,
			stdout: []string{"FAIL ledger_head: differs from the verified chain (201 entries)"}, stderr: "head_mismatch"},

		// Every checkpoint row is checked, not only those Run is given.
		{name: "junk middle checkpoint", tamper: []string{`UPDATE memvoy.checkpoint SET note = 'junk' WHERE tree_size = 150`}, args: db(), code: exitFailed,
			stdout: []string{"FAIL checkpoint tree_size=150: checkpoint row is not a signed note"}, stderr: "checkpoint_invalid"},
		{name: "checkpoint moved to another size", tamper: []string{`UPDATE memvoy.checkpoint SET tree_size = 160 WHERE tree_size = 150`}, args: db(), code: exitFailed,
			stdout: []string{"FAIL checkpoint tree_size=160: checkpoint row holds a checkpoint of tree size 150"}, stderr: "checkpoint_invalid"},
		{name: "middle checkpoint signature broken", tamper: []string{`UPDATE memvoy.checkpoint SET note = regexp_replace(note, '— (\S+) (\S{8})\S{4}', '— \1 \2AAAA') WHERE tree_size = 150`},
			args: db(), code: exitFailed, stdout: []string{"FAIL checkpoint tree_size=150: checkpoint row has an invalid signature"}, stderr: "checkpoint_invalid"},

		// The key_id column is not trusted: rows are grouped by the
		// signers in the note, so a row signed by an unknown key reaches Run.
		{name: "middle checkpoint by an unknown key", tamper: []string{`INSERT INTO memvoy.checkpoint (tenant_id, tree_size, merkle_root, head_hash, compact_range, note, key_id, signed_at)
VALUES ('` + testledger.Tenant + `', 120, '\x00', '\x00', '{}', $n$` + string(otherNote) + `$n$, '` + testledger.KeyName + `', now())`},
			args: db(), code: exitFailed, stdout: []string{"FAIL checkpoint tree_size=120"}, stderr: "checkpoint_"},

		// Archived (dropped) days: the run says so; a start past them works.
		{name: "archived", tamper: []string{"DELETE FROM memvoy.ledger_entry WHERE seq < 60"}, args: db(), code: exitFailed,
			stdout: []string{"FAIL database: entries 0..59 are not in the database"}, stderr: "entries_archived"},
		{name: "archived, from checkpoint", tamper: []string{"DELETE FROM memvoy.ledger_entry WHERE seq < 60"}, args: db(from100...), code: exitOK,
			stdout: []string{"OK from=100 entries=201"}},
		{name: "database ends before start", tamper: []string{"DELETE FROM memvoy.ledger_entry"}, args: db(from100...), code: exitFailed,
			stdout: []string{"database ends at 0 entries"}, stderr: "export_truncated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dsn, c := testDB(t)
			if tc.plain {
				load(t, c, plain)
			} else {
				load(t, c, l)
			}
			for _, q := range tc.tamper {
				if _, err := c.Exec(context.Background(), q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			code, out, errOut := runCLI(t, nil, tc.args(dsn)...)
			ok := code == tc.code && strings.Contains(errOut, tc.stderr) && (tc.absent == "" || !strings.Contains(out, tc.absent))
			for _, want := range tc.stdout {
				ok = ok && strings.Contains(out, want)
			}
			if !ok {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out, errOut)
			}
			if strings.Contains(out+errOut, "ledgertestpw") || strings.Contains(out+errOut, dsn) {
				t.Fatal("output names the connection string")
			}
		})
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// withPassword returns dsn with its password replaced.
func withPassword(t *testing.T, dsn, pw string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(u.User.Username(), pw)
	return u.String()
}
