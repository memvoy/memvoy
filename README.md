# memvoy
Open-source SDK, connectors, event schemas and ledger verifier for Memvoy: the control plane and ledger for AI agent memory.

Memvoy stores metadata only: ids, keyed hashes, versions, lineage, reads and actions. It never stores memory text or source text.

## Layout

| Path | What |
|---|---|
| `schemas/v<N>/` | JSON Schema 2020-12 wire formats, one directory per schema version: ingest batch, events, command (+ approval note), view grant, connector manifest, ledger entry. Source of truth for Go and Python. v2 is v1 plus `memory.read` paging (`page`, `total_results`) and an optional result `content_hash`; every v1 document is valid v2. The server accepts v1 and v2. |
| `schemas/v<N>/ledger/` | Payloads as stored in the ledger: wire kinds derived from `events/` (native values become `native_id` ULIDs), server kinds written by hand |
| `testdata/schemas/` | Examples every schema version must accept (`valid-*`) or reject (`invalid-*`, with the expected error path and keyword in `invalid-expected.json`) |
| `testdata/schemas-v2/` | Examples only v2 accepts or rejects; v1 rejects each `valid-*` one |
| `testdata/vectors/` | Golden vectors that Go and Python must reproduce byte for byte |
| `python/memvoy/` | Python SDK (`pip install memvoy`) |
| `python/memvoy_connectors/` | Store connectors and their contract test kit |
| `go/ledger/` | Ledger format: canonical JSON, hashing, chain, Merkle root, signed checkpoints, verify |
| `go/cmd/memvoy-verify/` | Checks a ledger export for tampering (see below) |

## Development

```sh
cd python && pip install -e ".[dev]" && ruff check . && pytest
cd go && go vet ./... && go test ./...
```

## Verifying a ledger export

```sh
memvoy-verify --key <verifier key> --origin memvoy.local/<install>/<tenant> --checkpoint <tree_size>.note export.jsonl
```

To check anchored storage from the last anchored checkpoint instead of seq 0, copy the anchor objects locally and run:

```sh
memvoy-verify --key <verifier key valid at that checkpoint> --origin memvoy.local/<install>/<tenant> \
  --from-checkpoint checkpoints/<size>.note --range checkpoints/<size>.range \
  --checkpoint checkpoints/<later size>.note --segments segments/
```

`--segments` reads every `<first>-<last>.jsonl.zst` object in the directory (regular files only; they must be contiguous) instead of an export. `--from-checkpoint` also works with an export file. With `--from-checkpoint`, `--key` must name the keys trusted at that checkpoint (after any earlier key rotation), and `--checkpoint` files older than it are rejected as a usage error: they cannot be checked from there. Every verdict line then carries `from=<size>`, because the run proves only what follows that checkpoint.

To check a live Memvoy database directly, give a Postgres connection string for its read-only login (`memvoy_readonly`). Keep the password out of the command line, where `ps` and shell history can see it: use `PGPASSWORD` or `~/.pgpass`. For a remote host, use `sslmode=verify-full`, because the default `prefer` silently falls back to plaintext:

```sh
PGPASSWORD=... memvoy-verify --key <verifier key> --origin memvoy.local/<install>/<tenant> \
  --checkpoint checkpoints/<latest anchored size>.note \
  --db 'postgres://memvoy_readonly@<host>/<db>?sslmode=verify-full'
```

How `--db` works:
- It reads the tenant's entries, payloads and stored checkpoints in one read-only snapshot. Every stored checkpoint row must hold a well-formed checkpoint of this log at its own tree size, and its signatures by `--key` keys must verify. Only the first and last checkpoint of each set of signers are checked against the tree itself.
- Stored checkpoints prove what `--key` signed. They don't prove completeness: whoever controls the database can delete its newest entries and checkpoint rows together. When no `--checkpoint` you pass reaches the end, the run prints a `NOTE` naming the entries proven only by stored checkpoints. Pass the latest anchored note with `--checkpoint` to rule out that kind of rollback.
- `ledger_head` must match the verified chain (`head_mismatch` otherwise).
- The archive job drops archived days from the database. If entries the run needs are gone, the run fails with `entries_archived` and names the first seq still held. Verify the archive separately, then run `--db` with `--from-checkpoint` at a checkpoint of at least that size.
- A tenant with nothing in the database (a new install, or the wrong `--origin`) prints `EMPTY` and exits 3.
- Database errors are printed as an `ERROR` line with the SQLSTATE only. The connection string is never printed.
- Signatures on checkpoint rows are checked against the keys given with `--key`. A row signed only by a key that a rotation moved to is checked against the ledger only when it is the first or last row of its signer. The rows in between have their format checked, but not their signature. Don't pass a later key with `--key` just to have those checked: `--key` sets the keys trusted from the start.
- Checking every stored checkpoint row's signature costs time: a run from seq 0 over a large ledger takes about three times as long as reading its entries alone. Use `--from-checkpoint` to verify only what follows an anchored checkpoint.
- The run holds one snapshot open, and that blocks the archive job's day drop until the run ends. It gives up after waiting 10 s for a lock. For large ledgers, run it against a replica or off-peak.

| Exit | Meaning |
|---|---|
| 0 | Every entry is consistent and covered by a signed checkpoint from a trusted key |
| 1 | Verification failed: stdout names the entry (`FAIL entry seq=N kind=K: ...`), stderr has a stable code |
| 2 | Usage or I/O error |
| 3 | Consistent, but entries after the last signed checkpoint (or all entries, if none was given) are not proven: anyone holding the export could have produced them. `--allow-unsigned-tail` turns this into 0 |

A ledger that records a database restore (`ledger.restore`) is never reported as `OK`. The status line reads `ACKNOWLEDGED_RESTORE`, a `RESTORE` line names the restore point and the minimum number of unanchored entries lost, and stderr says `acknowledged_restore`. The exit status is 0 only if every entry is signed. A checkpoint that disagrees with the restored history is accepted only if it was never anchored, covers re-issued entries, and was signed before the second the restore was recorded. Only the latest restore is consulted: a lost checkpoint that only an earlier restore explains fails verification (fail closed).

