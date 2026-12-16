package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/memvoy/memvoy/go/internal/testledger"
	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/anchor"
)

// The tables --db reads, as memvoy-platform's migrations create them
// (without partitions and indexes, which the reads do not depend on).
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
		if _, err := c.Exec(ctx, `INSERT INTO memvoy.ledger_entry (tenant_id, seq, at, v, alg, kind, refs, payload_hash, prev_hash, entry_hash, schema_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`, e.Tenant, int64(e.Seq), at, e.V, e.Alg, e.Kind, e.Refs,
			e.PayloadHash[:], e.PrevHash[:], x.EntryHash[:], e.SchemaVersion); err != nil {
			t.Fatal(err)
		}
		var salt, payload []byte
		var by *string
		if x.Payload != nil {
			salt, payload = x.Payload.Salt, x.Payload.Bytes
		} else {
			by = &x.RedactedBy
		}
		if _, err := c.Exec(ctx, `INSERT INTO memvoy.ledger_payload (tenant_id, payload_hash, at, salt, payload, redacted_by)
VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, e.Tenant, e.PayloadHash[:], at, salt, payload, by); err != nil {
			t.Fatal(err)
		}
		head.Range.Append(x.EntryHash)
		head.Hash = x.EntryHash
		head.NextSeq++
	}
	for _, n := range l.Checkpoints {
		size, ok := noteSize(n)
		if !ok {
			t.Fatal("unreadable checkpoint")
		}
		if _, err := c.Exec(ctx, `INSERT INTO memvoy.checkpoint (tenant_id, tree_size, merkle_root, head_hash, compact_range, note, key_id, signed_at)
VALUES ($1, $2, '\x00', '\x00', '{}', $3, $4, now())`, testledger.Tenant, int64(size), string(n), testledger.KeyName); err != nil {
			t.Fatal(err)
		}
	}
	st := head.State()
	if _, err := c.Exec(ctx, `INSERT INTO memvoy.ledger_head (tenant_id, next_seq, head_hash, compact_range, updated_at)
VALUES ($1, $2, $3, $4, now())`, testledger.Tenant, int64(st.NextSeq), st.HeadHash, st.CompactRange); err != nil {
		t.Fatal(err)
	}
	return lines
}

func TestDB(t *testing.T) {
	dsn, c := testDB(t)
	l, err := testledger.Generate(200, []int{100, 201}, map[int]bool{50: true}) // + 1 ledger.redact entry
	if err != nil {
		t.Fatal(err)
	}
	lines := load(t, c, l)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	db := []string{"--key", l.VerifierKey, "--origin", testledger.Origin, "--db", dsn}
	var r ledger.CompactRange
	for _, x := range lines[:100] {
		r.Append(x.EntryHash)
	}
	from := []string{"--key", l.VerifierKey, "--origin", testledger.Origin,
		"--from-checkpoint", write(t, "100.note", l.Checkpoints[0]), "--range", write(t, "100.range", anchor.MarshalRange(r)), "--db", dsn}

	check := func(name string, args []string, code int, stdout, stderr string) {
		t.Helper()
		got, out, errOut := runCLI(t, nil, args...)
		if got != code || !strings.Contains(out, stdout) || !strings.Contains(errOut, stderr) {
			t.Fatalf("%s: exit %d\nstdout %q\nstderr %q", name, got, out, errOut)
		}
		if strings.Contains(out+errOut, "ledgertestpw") || strings.Contains(out+errOut, dsn) {
			t.Fatalf("%s: output names the connection string", name)
		}
	}
	check("ok", db, exitOK, "OK entries=201 signed_through=201 ", "")
	check("ok reports redaction", db, exitOK, "REDACTED entry seq=50 by "+testledger.RedactCommand, "")
	check("ok from checkpoint", from, exitOK, "OK from=100 entries=201 signed_through=201 ", "")

	// --db always reads the database's checkpoints, so it needs keys.
	check("no key", []string{"--origin", testledger.Origin, "--db", dsn}, exitUsage, "", "usage_error")
	check("no origin", []string{"--key", l.VerifierKey, "--db", dsn}, exitUsage, "", "usage_error")
	check("db and export", append(append([]string{}, db...), "export.jsonl"), exitUsage, "", "usage:")
	check("db and segments", append(append([]string{}, db...), "--segments", t.TempDir()), exitUsage, "", "usage:")
	check("unreachable", []string{"--key", l.VerifierKey, "--origin", testledger.Origin, "--db",
		"postgres://u:ledgertestpw@127.0.0.1:1/x?sslmode=disable&connect_timeout=2"}, exitUsage, "", "io_error")
	other := strings.Replace(testledger.Origin, testledger.Tenant, "7f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b", 1)
	check("other tenant has nothing", []string{"--key", l.VerifierKey, "--origin", other, "--db", dsn}, exitFailed, "", "empty_export")

	// A changed payload fails as it would in an export.
	exec(`UPDATE memvoy.ledger_payload SET payload = payload || '\x20'::bytea WHERE payload_hash = $1`, lines[123].Entry.PayloadHash[:])
	check("payload changed", db, exitFailed, "FAIL entry seq=123", "payload_changed")
	exec(`UPDATE memvoy.ledger_payload SET payload = substr(payload, 1, length(payload) - 1) WHERE payload_hash = $1`, lines[123].Entry.PayloadHash[:])
	check("payload restored", db, exitOK, "OK entries=201", "")

	// ledger_head must be the verified head.
	exec(`UPDATE memvoy.ledger_head SET next_seq = next_seq + 1`)
	check("head ahead", db, exitFailed, "FAIL", "head_mismatch")
	exec(`UPDATE memvoy.ledger_head SET next_seq = next_seq - 1`)

	// Entries past the last checkpoint are reported unsigned. The
	// redaction's attestation is in that tail, so the run fails without
	// --allow-unsigned-tail.
	exec(`DELETE FROM memvoy.checkpoint WHERE tree_size = 201`)
	check("unsigned tail", db, exitFailed, "FAIL entry seq=50", "redaction_unattested")
	check("unsigned tail allowed", append(append([]string{}, db...), "--allow-unsigned-tail"), exitOK, "UNSIGNED entries=100..200", "")

	// An archived (dropped) day: the run says so, and a start at a
	// checkpoint after it still verifies the rest.
	exec(`DELETE FROM memvoy.ledger_entry WHERE seq < 60`)
	check("archived", db, exitFailed, "entries 0..59 are not in the database", "entries_archived")
	check("archived, from checkpoint", append(append([]string{}, from...), "--allow-unsigned-tail"), exitOK, "OK from=100 entries=201", "")
	exec(`DELETE FROM memvoy.ledger_entry WHERE seq >= 60`)
	check("database ends before start", from, exitFailed, "database ends at 0 entries", "export_truncated")
}
