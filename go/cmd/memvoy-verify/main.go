// Command memvoy-verify checks that a Memvoy ledger export has not been
// altered: every payload, entry and chain link, and optionally the signed
// checkpoints that cover it (design §7.8).
//
//	memvoy-verify [--key VERIFIER_KEY]... [--origin ORIGIN] [--checkpoint FILE]...
//	              [--allow-unsigned-tail] EXPORT.jsonl|-
//
// Results go to stdout; on failure a stable code goes to stderr. Exit status:
// 0 verified and every entry covered by a signed checkpoint, 1 verification
// failed, 2 usage or I/O error, 3 consistent but some entries are not covered
// by any signed checkpoint (0 instead with --allow-unsigned-tail).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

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
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "usage: memvoy-verify [--key VERIFIER_KEY]... [--origin ORIGIN] [--checkpoint FILE]... [--allow-unsigned-tail] EXPORT.jsonl|-")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitUsage
	}
	opts, err := options(keys, checkpoints, *origin)
	opts.AllowUnsignedTail = *allowTail
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "usage_error")
		return exitUsage
	}

	in := stdin
	if path := fs.Arg(0); path != "-" {
		f, err := os.Open(path)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "io_error")
			return exitUsage
		}
		defer f.Close()
		in = f
	}

	res, err := verify.Export(ctx, in, opts)
	var fail *verify.Failure
	switch {
	case errors.As(err, &fail):
		_, _ = fmt.Fprintf(stdout, "FAIL %s\n", fail.Error())
		_, _ = fmt.Fprintln(stderr, fail.Code)
		return exitFailed
	case errors.Is(err, verify.ErrConfig):
		_, _ = fmt.Fprintln(stderr, "usage_error")
		return exitUsage
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "io_error")
		return exitUsage
	}
	for _, r := range res.Redactions {
		_, _ = fmt.Fprintf(stdout, "REDACTED entry seq=%d by %s\n", r.Seq, r.RedactedBy)
	}
	complete := res.SignedThrough == res.Entries
	if complete || *allowTail {
		_, _ = fmt.Fprintf(stdout, "OK entries=%d signed_through=%d head=%s root=%s checkpoints=%d redactions=%d\n",
			res.Entries, res.SignedThrough, res.Head, res.Root, res.Checkpoints, len(res.Redactions))
	}
	if !complete {
		_, _ = fmt.Fprintf(stdout, "UNSIGNED entries=%d..%d not covered by any checkpoint\n", res.SignedThrough, res.Entries-1)
		if res.SignedThrough == 0 {
			_, _ = fmt.Fprintln(stdout, "NOTE no signed checkpoint: this proves only internal consistency; anyone could have produced this export")
		}
		if !*allowTail {
			_, _ = fmt.Fprintln(stderr, "unsigned_tail")
			return exitIncomplete
		}
	}
	return exitOK
}

func options(keys, files []string, origin string) (verify.Options, error) {
	opts := verify.Options{Origin: origin}
	if len(files) > 0 && (len(keys) == 0 || origin == "") {
		return opts, errors.New("checkpoints need --key and --origin")
	}
	if len(files) == 0 && (len(keys) > 0 || origin != "") {
		return opts, errors.New("--key and --origin need --checkpoint")
	}
	var vs []note.Verifier
	for _, k := range keys {
		v, err := note.NewVerifier(k)
		if err != nil {
			return opts, fmt.Errorf("verifier key: %w", err)
		}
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
	return opts, nil
}
