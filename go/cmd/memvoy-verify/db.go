package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/verify"
)

// Failure codes of a --db run, beyond the verify package's.
const (
	// codeHeadMismatch: ledger_head is not the head of the verified chain.
	codeHeadMismatch verify.Code = "head_mismatch"
	// codeEntriesArchived: entries the run needs are no longer in the
	// database (the archive job drops archived days, design §7.7).
	codeEntriesArchived verify.Code = "entries_archived"
)

// reKind is the entry kind rule: a failure names an entry's kind only when
// it is one, never arbitrary stored text.
var reKind = regexp.MustCompile(`^[a-z][a-z_]*(\.[a-z][a-z_]*)*$`)

// tenantOf returns the tenant of a well-formed origin
// (memvoy.local/<install>/<tenant>).
func tenantOf(origin string) (string, error) {
	parts := strings.Split(origin, "/")
	if len(parts) != 3 {
		return "", errors.New("malformed origin")
	}
	if o, err := ledger.Origin(parts[1], parts[2]); err != nil || o != origin {
		return "", errors.New("malformed origin")
	}
	return parts[2], nil
}

// verifyDB verifies the tenant's ledger in a live Memvoy database, read in
// one read-only snapshot: entries and payloads from seq 0 (or opts.From's
// tree size) in seq order, the database's signed checkpoints as unanchored
// ones, then ledger_head against the verified chain. Use a read-only login
// (memvoy_readonly). The database is not trusted: only signatures by
// opts.Trusted prove anything, as with an export.
func verifyDB(ctx context.Context, dsn string, opts verify.Options) (verify.Result, error) {
	tenant, err := tenantOf(opts.Origin)
	if err != nil {
		return verify.Result{}, fmt.Errorf("%w: %w", verify.ErrConfig, err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return verify.Result{}, errors.New("database: bad connection string") // never echo the DSN: it may hold a password
	}
	cfg.RuntimeParams["application_name"] = "memvoy-verify"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return verify.Result{}, errors.New("database: cannot connect")
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return verify.Result{}, errors.New("database: cannot begin a read-only transaction")
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // read only

	start := uint64(0)
	if opts.From != nil {
		size, ok := noteSize(opts.From.Checkpoint)
		if !ok {
			return verify.Result{}, fmt.Errorf("%w: unreadable start checkpoint", verify.ErrConfig)
		}
		start = size // unverified here: Run checks the start checkpoint
	}

	// What the database holds. Archived days are dropped from it, oldest
	// first, so a ledger that starts after the run's start has been
	// archived (or lost): say so instead of reporting missing entries.
	var lo, hi *int64
	if err := tx.QueryRow(ctx, `SELECT min(seq), max(seq) FROM memvoy.ledger_entry WHERE tenant_id = $1`, tenant).Scan(&lo, &hi); err != nil {
		return verify.Result{}, dbError("read entries", err)
	}
	if lo != nil && uint64(*lo) > start {
		return verify.Result{}, &verify.Failure{Code: codeEntriesArchived, Seq: start,
			Msg: fmt.Sprintf("entries %d..%d are not in the database (archived days are dropped from it); verify them from the archive or an export, and the database with --from-checkpoint at a checkpoint of at least %d entries",
				start, *lo-1, *lo)}
	}
	if opts.From != nil && (hi == nil || uint64(*hi)+1 < start) {
		end := uint64(0)
		if hi != nil {
			end = uint64(*hi) + 1
		}
		return verify.Result{}, &verify.Failure{Code: verify.CodeExportTruncated, Seq: start,
			Msg: fmt.Sprintf("database ends at %d entries, before the start checkpoint", end)}
	}

	if opts.Unanchored, err = dbCheckpoints(ctx, tx, tenant, start); err != nil {
		return verify.Result{}, err
	}
	rows, err := tx.Query(ctx, `SELECT e.seq, e.at, e.v, e.alg, e.kind, e.refs, e.payload_hash, e.prev_hash, e.entry_hash, e.schema_version,
  p.salt, p.payload, p.redacted_by
FROM memvoy.ledger_entry e
LEFT JOIN memvoy.ledger_payload p ON p.tenant_id = e.tenant_id AND p.payload_hash = e.payload_hash AND p.at = e.at
WHERE e.tenant_id = $1 AND e.seq >= $2 ORDER BY e.seq, e.at`, tenant, int64(min(start, math.MaxInt64)))
	if err != nil {
		return verify.Result{}, dbError("read entries", err)
	}
	res, err := verify.Run(ctx, &dbSource{rows: rows, tenant: tenant}, opts)
	if err != nil {
		return res, err
	}
	if err := checkHead(ctx, tx, tenant, res); err != nil {
		return verify.Result{}, err
	}
	return res, nil
}

// dbCheckpoints returns the database's checkpoint notes from tree size start
// on. A later checkpoint signed by the same key covers everything an earlier
// one does, so only each key's first and last are needed: the first proves
// a rotation to that key, the last the history it signed.
func dbCheckpoints(ctx context.Context, tx pgx.Tx, tenant string, start uint64) ([][]byte, error) {
	rows, err := tx.Query(ctx, `SELECT note FROM (
  SELECT note, tree_size,
    tree_size = min(tree_size) OVER (PARTITION BY key_id) AS first_of_key,
    tree_size = max(tree_size) OVER (PARTITION BY key_id) AS last_of_key
  FROM memvoy.checkpoint WHERE tenant_id = $1 AND tree_size >= $2) c
WHERE first_of_key OR last_of_key ORDER BY tree_size`, tenant, int64(min(start, math.MaxInt64)))
	if err != nil {
		return nil, dbError("read checkpoints", err)
	}
	notes, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([]byte, error) {
		var s string
		err := r.Scan(&s)
		return []byte(s), err
	})
	if err != nil {
		return nil, dbError("read checkpoints", err)
	}
	return notes, nil
}

// checkHead requires ledger_head, the cached head the sequencer appends
// from, to be the head of the verified chain.
func checkHead(ctx context.Context, tx pgx.Tx, tenant string, res verify.Result) error {
	mismatch := &verify.Failure{Code: codeHeadMismatch, Seq: res.Entries,
		Msg: fmt.Sprintf("ledger_head differs from the verified chain (%d entries)", res.Entries)}
	var st ledger.HeadState
	var next int64
	err := tx.QueryRow(ctx, `SELECT next_seq, head_hash, compact_range FROM memvoy.ledger_head WHERE tenant_id = $1`, tenant).
		Scan(&next, &st.HeadHash, &st.CompactRange)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return mismatch
	case err != nil:
		return dbError("read ledger_head", err)
	case next < 0:
		return mismatch
	}
	st.Tenant, st.NextSeq = tenant, uint64(next)
	last := &ledger.LastEntry{Seq: res.Entries - 1, EntryHash: res.Head[:]}
	h, err := ledger.RestoreHead(st, last)
	if err != nil || h.NextSeq != res.Entries || h.Hash != res.Head || h.Range.Root() != res.Root {
		return mismatch
	}
	return nil
}

// dbError reports a database error by its SQLSTATE class only: messages
// can quote stored values.
func dbError(what string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("database: %s: %w", what, err)
	}
	var pe interface{ SQLState() string }
	if errors.As(err, &pe) {
		return fmt.Errorf("database: %s: SQLSTATE %s", what, pe.SQLState())
	}
	return fmt.Errorf("database: %s failed", what)
}

// dbSource yields the rows of one entries query as export lines. Rows come
// as stored, duplicates and gaps included: Run checks them. An entry whose
// payload row is missing comes back with an empty payload, which fails its
// payload hash rather than vanishing from the stream.
type dbSource struct {
	rows   pgx.Rows
	tenant string
}

func (s *dbSource) Next(context.Context) (ledger.ExportLine, error) {
	if !s.rows.Next() {
		if err := s.rows.Err(); err != nil {
			return ledger.ExportLine{}, dbError("read entries", err)
		}
		return ledger.ExportLine{}, io.EOF
	}
	var (
		seq                         int64
		at                          time.Time
		v                           int16
		l                           ledger.ExportLine
		ph, prev, eh, salt, payload []byte
		redactedBy                  *string
		refs                        []*string
	)
	if err := s.rows.Scan(&seq, &at, &v, &l.Entry.Alg, &l.Entry.Kind, &refs, &ph, &prev, &eh, &l.Entry.SchemaVersion,
		&salt, &payload, &redactedBy); err != nil {
		return ledger.ExportLine{}, dbError("read entries", err)
	}
	changed := func(why string) error {
		f := &verify.Failure{Code: verify.CodeEntryChanged, Seq: uint64(max(seq, 0)), Msg: "entry changed (" + why + ")"}
		if reKind.MatchString(l.Entry.Kind) {
			f.Kind = l.Entry.Kind
		}
		return f
	}
	if len(ph) != len(ledger.Hash{}) || len(prev) != len(ledger.Hash{}) || len(eh) != len(ledger.Hash{}) || seq < 0 {
		return ledger.ExportLine{}, changed("malformed row")
	}
	// refs is NOT NULL, but its elements can be NULL: an entry that was
	// changed, named as such rather than failing the scan.
	l.Entry.Refs = make([]string, len(refs))
	for i, r := range refs {
		if r == nil {
			return ledger.ExportLine{}, changed("a ref is NULL")
		}
		l.Entry.Refs[i] = *r
	}
	l.Entry.Seq, l.Entry.At, l.Entry.V, l.Entry.Tenant = uint64(seq), ledger.FormatAt(at), int(v), s.tenant
	l.Entry.PayloadHash, l.Entry.PrevHash, l.EntryHash = ledger.Hash(ph), ledger.Hash(prev), ledger.Hash(eh)
	if redactedBy != nil {
		l.RedactedBy = *redactedBy
	} else {
		l.Payload = &ledger.Payload{Salt: salt, Bytes: payload}
	}
	return l, nil
}

// Close releases the query; Run calls it.
func (s *dbSource) Close() error { s.rows.Close(); return nil }
