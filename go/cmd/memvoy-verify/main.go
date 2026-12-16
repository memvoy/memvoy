// Command memvoy-verify checks that a Memvoy ledger export has not been
// altered: every payload, entry and chain link, and optionally the signed
// checkpoints that cover it (design §7.8).
//
//	memvoy-verify [--key VERIFIER_KEY]... [--origin ORIGIN] [--checkpoint FILE]...
//	              [--from-checkpoint FILE --range FILE] [--allow-unsigned-tail]
//	              EXPORT.jsonl|- | --segments DIR | --db DSN
//
// --from-checkpoint and --range start verification at an anchored
// checkpoint (<size>.note and its <size>.range sidecar) instead of seq 0;
// --key must then name the keys valid at that checkpoint. --segments reads
// the anchored segment objects (<first>-<last>.jsonl.zst) in DIR instead of
// an export.
//
// --db reads a live Memvoy database instead (a Postgres connection string;
// use the read-only login memvoy_readonly), in one read-only snapshot: the
// entries of the --origin tenant, its stored checkpoints (as unanchored: a
// database alone can drop them), and ledger_head, which must be the head of
// the verified chain. It needs --key and --origin. Archived days are no
// longer in the database: if entries the run needs were dropped, it fails
// with entries_archived; start --from-checkpoint after them.
//
// Results go to stdout; on failure a stable code goes to stderr. Exit status:
// 0 verified and every entry covered by a signed checkpoint, 1 verification
// failed, 2 usage or I/O error, 3 consistent but some entries are not covered
// by any signed checkpoint (0 instead with --allow-unsigned-tail).
//
// A ledger that records a database restore (design §7.11) is never reported
// as OK: the status line reads ACKNOWLEDGED_RESTORE, a RESTORE line gives the
// details, and stderr says acknowledged_restore. The exit status is still 0
// when every entry is signed.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"

	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/anchor"
	"github.com/memvoy/memvoy/go/ledger/verify"
	"golang.org/x/mod/sumdb/note"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
	// exitIncomplete: the export is consistent, but entries past the last
	// signed checkpoint are not proven.
	exitIncomplete = 3
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memvoy-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var keys, checkpoints multiFlag
	fs.Var(&keys, "key", "trusted checkpoint verifier key (name+hash+base64), repeatable")
	fs.Var(&checkpoints, "checkpoint", "signed checkpoint note file, repeatable")
	origin := fs.String("origin", "", "log origin the checkpoints must name: memvoy.local/<install>/<tenant>")
	allowTail := fs.Bool("allow-unsigned-tail", false, "exit 0 even if entries after the last checkpoint are unsigned")
	fromCP := fs.String("from-checkpoint", "", "start at this anchored checkpoint note instead of seq 0 (needs --range)")
	rangeFile := fs.String("range", "", "the .range sidecar of --from-checkpoint")
	segDir := fs.String("segments", "", "read the anchored segments (<first>-<last>.jsonl.zst) in this directory instead of an export")
	dsn := fs.String("db", "", "read the live database at this Postgres connection string (read-only login) instead of an export; needs --key and --origin")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "usage: memvoy-verify [--key VERIFIER_KEY]... [--origin ORIGIN] [--checkpoint FILE]... [--from-checkpoint FILE --range FILE] [--allow-unsigned-tail] EXPORT.jsonl|- | --segments DIR | --db DSN")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sources := 0
	for _, set := range []bool{*segDir != "", *dsn != "", fs.NArg() > 0} {
		if set {
			sources++
		}
	}
	if sources != 1 || fs.NArg() > 1 {
		fs.Usage()
		return exitUsage
	}
	opts, err := options(keys, checkpoints, *origin, *fromCP, *rangeFile, *dsn != "")
	opts.AllowUnsignedTail = *allowTail
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "usage_error")
		return exitUsage
	}

	var src verify.Source
	switch {
	case *dsn != "":
		// verifyDB runs verify itself, inside its database snapshot.
	case *segDir != "":
		segs, err := segments(*segDir)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "io_error")
			return exitUsage
		}
		src = verify.Segments(segs)
	case fs.Arg(0) == "-":
		src = verify.ExportSource(stdin)
	default:
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "io_error")
			return exitUsage
		}
		defer f.Close()
		src = verify.ExportSource(f)
	}

	var res verify.Result
	if *dsn != "" {
		res, err = verifyDB(ctx, *dsn, opts)
	} else {
		res, err = verify.Run(ctx, src, opts)
	}
	var fail *verify.Failure
	switch {
	case errors.As(err, &fail):
		_, _ = fmt.Fprintf(stdout, "FAIL %s\n", failText(fail))
		_, _ = fmt.Fprintln(stderr, fail.Code)
		return exitFailed
	case errors.Is(err, errEmptyDB):
		_, _ = fmt.Fprintf(stdout, "EMPTY %s %s (a new install, or the wrong --origin)\n", err.Error(), opts.Origin)
		_, _ = fmt.Fprintln(stderr, "empty_database")
		return exitIncomplete
	case errors.Is(err, errBadDSN):
		_, _ = fmt.Fprintf(stdout, "ERROR %s\n", err.Error())
		_, _ = fmt.Fprintln(stderr, "usage_error")
		return exitUsage
	case errors.Is(err, verify.ErrConfig):
		_, _ = fmt.Fprintln(stderr, "usage_error")
		return exitUsage
	case err != nil:
		if *dsn != "" {
			_, _ = fmt.Fprintf(stdout, "ERROR %s\n", err.Error()) // DSN-free by construction
		}
		_, _ = fmt.Fprintln(stderr, "io_error")
		return exitUsage
	}
	for _, r := range res.Redactions {
		_, _ = fmt.Fprintf(stdout, "REDACTED entry seq=%d by %s\n", r.Seq, r.RedactedBy)
	}
	for _, r := range res.Rotations {
		if r.SignedAt > 0 {
			_, _ = fmt.Fprintf(stdout, "KEY_ROTATION entry seq=%d old=%s new=%s signed_at=%d\n", r.Seq, r.OldKey, r.NewKey, r.SignedAt)
		} else {
			_, _ = fmt.Fprintf(stdout, "KEY_ROTATION entry seq=%d old=%s new=%s not yet signed (trust stays on the old key)\n", r.Seq, r.OldKey, r.NewKey)
		}
	}
	for _, r := range res.Restores {
		_, _ = fmt.Fprintf(stdout, "RESTORE acknowledged restore at seq=%d: seqs from %d were re-issued; %d lost unanchored checkpoints, at least %d unanchored entries lost\n",
			r.Seq, r.ReissuedFrom, r.LostCheckpoints, r.LostEntries)
	}
	complete := res.SignedThrough == res.Entries
	restored := len(res.Restores) > 0
	// A run from a checkpoint proves only what follows it: say so on every
	// verdict line.
	from := ""
	if opts.From != nil {
		from = fmt.Sprintf("from=%d ", res.Start)
	}
	if complete || *allowTail {
		// An acknowledged restore is never reported as OK: entries were lost.
		status := "OK"
		if restored {
			status = "ACKNOWLEDGED_RESTORE"
		}
		_, _ = fmt.Fprintf(stdout, "%s %sentries=%d signed_through=%d head=%s root=%s checkpoints=%d redactions=%d\n",
			status, from, res.Entries, res.SignedThrough, res.Head, res.Root, res.Checkpoints, len(res.Redactions))
	}
	if *dsn != "" && pinnedThrough(opts) < res.SignedThrough {
		// The database's own checkpoints prove what --key signed, but whoever
		// controls the database can delete its newest entries and checkpoint
		// rows together: completeness needs a checkpoint from elsewhere.
		_, _ = fmt.Fprintf(stdout, "NOTE entries %d..%d are signed only by checkpoints stored in the database: this proves what --key signed, not that no later entries were removed; pass --checkpoint with the latest anchored note to prove completeness\n",
			pinnedThrough(opts), res.SignedThrough-1)
	}
	if !complete {
		_, _ = fmt.Fprintf(stdout, "UNSIGNED %sentries=%d..%d not covered by any checkpoint\n", from, res.SignedThrough, res.Entries-1)
		if res.SignedThrough == 0 {
			_, _ = fmt.Fprintln(stdout, "NOTE no signed checkpoint: this proves only internal consistency; anyone could have produced this export")
		}
		if !*allowTail {
			_, _ = fmt.Fprintln(stderr, "unsigned_tail")
			return exitIncomplete
		}
	}
	if restored {
		_, _ = fmt.Fprintln(stderr, string(verify.StatusAcknowledgedRestore))
	}
	return exitOK
}

// pinnedThrough is the largest tree size of a checkpoint given on the
// command line (--checkpoint, --from-checkpoint), unverified: Run has
// already matched each against the ledger.
func pinnedThrough(opts verify.Options) uint64 {
	var top uint64
	cps := opts.Checkpoints
	if opts.From != nil {
		cps = append(cps[:len(cps):len(cps)], opts.From.Checkpoint)
	}
	for _, b := range cps {
		if size, ok := noteSize(b); ok {
			top = max(top, size)
		}
	}
	return top
}

// failText is a failure's stdout text. The database run's own codes name
// what they are about, not an entry.
func failText(f *verify.Failure) string {
	switch f.Code {
	case codeHeadMismatch:
		return "ledger_head: " + f.Msg
	case codeEntriesArchived:
		return "database: " + f.Msg
	}
	return f.Error()
}

// options builds the verify options from the flags. A database run (db)
// always checks the database's checkpoints, so it needs --key and --origin.
func options(keys, files []string, origin, fromCP, rangeFile string, db bool) (verify.Options, error) {
	opts := verify.Options{Origin: origin}
	signed := len(files) > 0 || fromCP != "" || db
	if (fromCP == "") != (rangeFile == "") {
		return opts, errors.New("--from-checkpoint and --range go together")
	}
	if signed && (len(keys) == 0 || origin == "") {
		return opts, errors.New("checkpoints need --key and --origin")
	}
	if !signed && (len(keys) > 0 || origin != "") {
		return opts, errors.New("--key and --origin need --checkpoint or --from-checkpoint")
	}
	if fromCP != "" {
		cp, err := os.ReadFile(fromCP)
		if err != nil {
			return opts, fmt.Errorf("read start checkpoint: %w", err)
		}
		rg, err := os.ReadFile(rangeFile)
		if err != nil {
			return opts, fmt.Errorf("read range: %w", err)
		}
		opts.From = &verify.Start{Checkpoint: cp, Range: rg}
	}
	// A key given twice is the same key: keep one, or the verifier list is
	// ambiguous and no signature opens. Two different keys with the same
	// name and hash are a usage error.
	var vs []note.Verifier
	given := map[string]string{} // name+hash -> key
	for _, k := range keys {
		v, err := note.NewVerifier(k)
		if err != nil {
			return opts, fmt.Errorf("verifier key: %w", err)
		}
		id := fmt.Sprintf("%s+%08x", v.Name(), v.KeyHash())
		if prev, ok := given[id]; ok {
			if prev != k {
				return opts, errors.New("two different --key values with the same name and hash")
			}
			continue
		}
		given[id] = k
		vs = append(vs, v)
	}
	if len(vs) > 0 {
		opts.Trusted = note.VerifierList(vs...)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return opts, fmt.Errorf("read checkpoint: %w", err)
		}
		opts.Checkpoints = append(opts.Checkpoints, b)
	}
	// Checkpoints older than the start cannot be checked (the keys given are
	// the ones trusted at the start), so asking for them is a usage error.
	if opts.From != nil {
		if start, ok := noteSize(opts.From.Checkpoint); ok {
			for _, b := range opts.Checkpoints {
				if size, ok := noteSize(b); ok && size < start {
					return opts, errors.New("--checkpoint older than --from-checkpoint")
				}
			}
		}
	}
	return opts, nil
}

// noteSize returns the tree size in a checkpoint note's body, unverified:
// it is used only to reject flag combinations; Run checks signatures.
func noteSize(msg []byte) (uint64, bool) {
	i := bytes.Index(msg, []byte("\n\n"))
	if i < 0 {
		return 0, false
	}
	cp, err := ledger.ParseCheckpoint(string(msg[:i+1]))
	return cp.Size, err == nil
}

// openRegular opens path only if it is a regular file, so a FIFO or device
// named like a segment cannot block or feed the verifier.
func openRegular(path string) (io.ReadCloser, error) {
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close() // rejecting it anyway
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// segments lists the segment objects in dir, ordered by first seq. Other
// files are ignored; a *.jsonl.zst file with any other name is an error.
// Run checks that the segments are contiguous.
func segments(dir string) ([]verify.Segment, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var segs []verify.Segment
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl.zst") {
			continue
		}
		first, last, err := anchor.ParseSegmentFile(e.Name())
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, e.Name())
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
			return nil, errors.New("segment object is not a regular file")
		}
		segs = append(segs, verify.Segment{First: first, Last: last, Open: func(context.Context) (io.ReadCloser, error) {
			return openRegular(path)
		}})
	}
	if len(segs) == 0 {
		return nil, errors.New("no segment objects")
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].First < segs[j].First })
	return segs, nil
}
