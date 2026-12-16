# Coding conventions

Short and enforceable. CI enforces what it can; the Code Reviewer enforces the rest and cites rule ids
(e.g. "G4") in reviews. A PR that breaks a rule needs a fix or an explicit, written exception from the
Maruf agent in the PR thread. Design: memvoy-hub `docs/ENGINEERING-DESIGN.md`; decisions: `DECISIONS.md`.

## M. Metadata-only rule (applies to every language, overrides everything below)

- **M1** Never write memory text, message text, query text, metadata *values*, filter values, tool
  arguments, store-native ids, secrets, tokens or exception messages to any log, metric label, span,
  error string returned to a client, database column not designed for it, fixture, spill file or test
  output. Store-native ids go only to the `native_id` table (design §8.4).
- **M2** Copy fields by allowlist. No generic "serialize this object", `%+v` of a struct, `repr()`,
  `__dict__`, `json.dumps(obj)` or `vars()` of a value that holds caller data.
- **M3** Failures are reported by class only: Go `logging.ErrorClass(err)`, Python `type(exc).__name__`.
  Never `err.Error()`, `str(exc)`, tracebacks or `logger.exception` in anything that leaves the process.
- **M4** Every code path that touches caller data has a leak-canary test (see T4).

## G. Go

- **G1 Format and lint.** `gofmt`, `go vet`, `staticcheck` (pinned version, as in CI) and
  `go mod tidy -diff` are clean. No `//lint:ignore` without a reason on the same line.
- **G2 Errors.** Wrap with the operation, not the data: `fmt.Errorf("ledger append: %w", err)`, never
  `fmt.Errorf("append %q: %w", text, err)`. Error strings lowercase, no trailing punctuation. Compare
  with `errors.Is`/`errors.As`, never by string. Declare sentinels as `var ErrX = errors.New("...")`.
  Handle an error once: either return it or log it, not both. Never discard an error silently; if
  ignoring is right, write `_ = f() // reason`.
- **G3 API errors.** HTTP/CLI responses carry a stable snake_case code (`bad_signature`) and a constant
  message; never `err.Error()`.
- **G4 Context.** Every function that does I/O, blocks or starts a goroutine takes
  `ctx context.Context` as its first parameter. Never store a context in a struct. `context.Background()`
  only in `main`, tests and top-level job starters. Every goroutine has an owner that stops it on
  `ctx.Done()` and waits for it on shutdown.
- **G5 No panics in libraries.** `panic` only for programmer errors that cannot depend on input (e.g.
  `regexp.MustCompile` of a constant at package level). Input, I/O and config problems return errors.
  `log.Fatal`/`os.Exit` only in `main`.
- **G6 Logging.** `log/slog` through the project logger only; no `fmt.Print*`, `log.Print*` or
  `println` outside `main` and tests. Messages are constant strings; facts go in attributes whose keys
  are on the allowlist (memvoy-platform `go/internal/logging`). Adding a key to the allowlist is a
  reviewed change: name only ids Memvoy generates, counts, durations, statuses and class names.
- **G7 Tests.** Table-driven (`tests := []struct{ name string; ... }` + `t.Run(tt.name, ...)`) when a
  function has more than two cases. `-race` clean. Fixtures live in `testdata/`. Use `t.TempDir()`,
  `t.Setenv()`, `t.Cleanup()`; no sleeps for synchronisation. Tests needing Docker (Postgres, MinIO,
  Dex) carry the build tag `integration`; plain `go test ./...` never needs Docker or network.
- **G8 Packages.** `internal/` by default; export only what another package uses. No `util`, `common`,
  `helpers` packages. Interfaces are declared by the consumer, kept small.
- **G9 Crypto and encoding.** Standard library or the libraries named in the design only
  (`cyberphone/json-canonicalization`, `crypto/ed25519`, `crypto/hmac`). Compare secrets with
  `hmac.Equal`/`subtle.ConstantTimeCompare`. Never roll your own.
- **G10 Decoding security-relevant JSON.** JSON from an untrusted or signed source whose keys decide
  a security outcome (attestations, `kind`, commands, grants, checkpoints, ledger payloads, upcaster
  output) is canonicalized first (`ledger.Canonicalize`, which rejects duplicate keys and invalid
  UTF-8). It is then decoded into a case-sensitive `map[string]json.RawMessage` with exact-key
  checks: required keys present, no others, values of the right type. Never rely on `encoding/json`
  struct decoding for such keys: it matches keys case-insensitively, keeps the last duplicate and
  ignores unknown keys. (`DisallowUnknownFields` plus an exact-key check of the canonical bytes is
  acceptable.) Each such decoder has negative tests for a miscased key, a duplicate key and an extra
  key.

## P. Python

- **P1 Format and lint.** `ruff format` and `ruff check` clean with the repo config (rules
  `E F W I B UP G LOG T20 BLE S110 S112`). `# noqa` needs the rule id and a reason.
- **P2 Typing.** All package code is fully annotated and passes `mypy --strict`. Tests are exempt.
  No `Any` in public signatures unless the wrapped library's own signature uses it.
- **P3 Exceptions.** No bare `except:` and no `except Exception` except at a documented boundary where
  the SDK must never break the caller (then `# noqa: BLE001 - SDK boundary`, count it, report the
  class only). Never `except ...: pass`. Raise specific exception classes defined by the package;
  messages are constant (no f-string with values).
- **P4 Logging.** `logging.getLogger(__name__)` only; no `print`. Constant messages with `%s`
  arguments limited to counts, durations, Memvoy-generated ids and class names; never f-strings in
  log calls (ruff G004). Never `logger.exception` or `exc_info=True`. The SDK logs at DEBUG at most
  per event and never logs event bodies (design §9.7).
- **P5 Hot path (SDK).** No network I/O, no blocking lock waits and no allocation-heavy work on the
  caller's thread (design §9.9, P1 budget). Anything slow goes to the background sender.
- **P6 Decoding security-relevant JSON.** Same rule as G10: canonicalize (or parse with an
  `object_pairs_hook` that rejects duplicate keys), then check exact keys and value types. Never
  read such fields with `dict.get` on a document that may hold extra keys.

## T. Tests

- **T1** Tests ship in the same PR as the code and cover the issue's acceptance test by name.
- **T2** No external network in unit tests. Docker services only in `integration` tests (Go build tag
  `integration`, pytest marker `integration`).
- **T3 Golden vectors.** Formats shared by Go and Python (canonical JSON, keyed hashes, HKDF, entry and
  payload hashes, Merkle roots, signed notes, signatures) are tested in both languages against the
  same files in memvoy `testdata/vectors/`. Vectors are append-only: changing an existing vector's
  bytes is a format break and needs a Maruf decision.
- **T4 Leak canaries.** Plant a unique string (e.g. `CANARY-<test>-7f3a`) in every caller-controlled
  input the code touches (text, query, metadata values, filter values, tool args, ids, exception
  messages), then assert it appears nowhere in logs, stored rows, files, metrics or returned errors.
- **T5** Tests are deterministic: fixed clocks, seeded randomness, no order dependence.

## N. Naming

- **N1** Go: short lowercase package names; `ID`, `URL`, `HTTP`, `JSON` in caps (`tenantID`). Python:
  PEP 8 (`snake_case`, `CapWords`, `UPPER_CASE` constants).
- **N2** JSON fields, log keys, config keys and DB columns: `snake_case`. Event kinds: dotted lowercase
  (`memory.write`). Error codes: `snake_case`.
- **N3** Env vars: `MEMVOY_<SECTION>_<KEY>`. Metrics: `memvoy_<component>_<what>_<unit>`, counters end
  in `_total`; labels never carry caller data or unbounded values.
- **N4** Ids Memvoy creates are ULIDs. Keyed hashes carry their `kN:` prefix.
- **N5** Branches: `<milestone>/<issue#>-<slug>` (e.g. `m01/3-ledger-module`).

## D. Dependencies

- **D1** Minimal. Standard library first. A new direct dependency needs one line in the PR's
  "Risks" section: why, licence, maintenance status. The SDK (`memvoy`) has no required dependencies
  beyond those in the design; store integrations go in extras (`memvoy[mem0]`).
- **D2 Pinned.** Go: `go.mod` + `go.sum` committed and tidy. Python libraries (`memvoy`,
  `memvoy-connectors`): ranges bounded by major (`mem0ai>=2,<3`). Python services: exact pins in a
  lock file. Dev tools and CI tools: exact versions (`ruff==`, `staticcheck@vX.Y.Z`).
- **D3** Licences compatible with Apache-2.0 (no GPL/AGPL/SSPL). No vendored copies of other code.
- **D4** GitHub Actions: official `actions/*` by major tag; any third-party action pinned to a full
  commit SHA. Workflows default to `permissions: contents: read`.

## C. Commits and pull requests

- **C1** Never push to `main`; one branch per issue (N5); never merge your own PR. The Maruf agent
  merges after CI passes and the Code Reviewer approves.
- **C2** Commit subject: imperative, <= 72 chars, what changed (`Add Merkle root for ledger
  checkpoints`). Body: why, when not obvious. End every commit with the attribution line in
  memvoy-hub `briefs/build-rules.md`. Commit identity: the configured GitHub noreply.
- **C3** One coherent unit per PR, ~300-600 changed lines including tests.
- **C4** PR description, in this order (template in `.github/pull_request_template.md`):
  **Builds** · **What it does (plain English)** · **Why now** · **How we know it works** ·
  **Risks / things to look at** · **Size**, ending with the attribution line from
  `briefs/build-rules.md`.
- **C5** Review fixes go on the same branch as new commits (no force-push after review starts) so the
  reviewer can diff them. An approval names the head commit SHA it covers; merge only when the PR
  head equals that SHA.
- **C6** No secrets, keys, tokens, personal emails or real customer data in commits, fixtures or PR
  text. Test keys are generated in the test or clearly named `test-only`.

## R. This repo (memvoy, public)

- **R1 Public surface.** Names exported from `memvoy/__init__.py`, `memvoy_connectors` and Go `ledger`
  are public API under SemVer; breaking one needs a major version and a Maruf decision. Everything
  else is private (`_name` in Python, `internal/` in Go).
- **R2** Go `ledger` does no logging, no network and no file I/O of its own; it takes `io.Reader`s or
  bytes. `memvoy-verify` writes results to stdout and failure codes to stderr.
- **R3 Schemas.** `schemas/v<N>/` is the source of truth, one directory per schema version. Event bodies
  stay `additionalProperties: false`. Every schema change ships `valid-*` and `invalid-*` examples in
  `testdata/schemas/` (checked against every version) or `testdata/schemas-v<N>/` (only that version);
  removing or retyping a field needs a new schema version (design §4.5).
- **R4** Python code runs on 3.10+ (CI matrix 3.10 and 3.12). The SDK has no required dependencies;
  store integrations live in extras.
- **R5** This repo is public: no internal hostnames, customer names, private design text or
  memvoy-platform code in code, comments, fixtures or PR text.

## Commands

```sh
cd python && pip install -e ".[dev]" && ruff format --check . && ruff check . && mypy && pytest
cd go && gofmt -l . && go vet ./... && go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./... \
  && go mod tidy -diff && go test -race ./...
```
