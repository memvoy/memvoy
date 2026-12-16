# memvoy
Open-source SDK, connectors, event schemas and ledger verifier for Memvoy: the control plane and ledger for AI agent memory.

Memvoy stores metadata only: ids, keyed hashes, versions, lineage, reads and actions. It never stores memory text or source text.

## Layout

| Path | What |
|---|---|
| `schemas/v1/` | JSON Schema 2020-12 wire formats: ingest batch, events, command (+ approval note), view grant, connector manifest, ledger entry. Source of truth for Go and Python. |
| `schemas/v1/ledger/` | Payloads as stored in the ledger: wire kinds derived from `events/` (native values become `native_id` ULIDs), server kinds written by hand |
| `testdata/schemas/` | Examples each schema must accept (`valid-*`) or reject (`invalid-*`, with the expected error path and keyword in `invalid-expected.json`) |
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

To check a live Memvoy database directly, give a Postgres connection string for its read-only login (`memvoy_readonly`):

```sh
memvoy-verify --key <verifier key> --origin memvoy.local/<install>/<tenant> --db 'postgres://memvoy_readonly@<host>/<db>'
```

`--db` reads the tenant's entries, payloads and stored checkpoints in one read-only snapshot. The stored checkpoints count as unanchored, because whoever controls the database could drop them; add anchored ones with `--checkpoint`. Then `ledger_head` must match the verified chain (`head_mismatch` otherwise). The archive job drops archived days from the database. If entries the run needs are gone, it fails with `entries_archived` and names the first seq still held. In that case, verify the archive separately and run `--db` with `--from-checkpoint` at a checkpoint of at least that size. The connection string is never printed.

| Exit | Meaning |
|---|---|
| 0 | Every entry is consistent and covered by a signed checkpoint from a trusted key |
| 1 | Verification failed: stdout names the entry (`FAIL entry seq=N kind=K: ...`), stderr has a stable code |
| 2 | Usage or I/O error |
| 3 | Consistent, but entries after the last signed checkpoint (or all entries, if none was given) are not proven: anyone holding the export could have produced them. `--allow-unsigned-tail` turns this into 0 |

A ledger that records a database restore (`ledger.restore`) is never reported as `OK`. The status line reads `ACKNOWLEDGED_RESTORE`, a `RESTORE` line names the restore point and the minimum number of unanchored entries lost, and stderr says `acknowledged_restore`. The exit status is 0 only if every entry is signed. A checkpoint that disagrees with the restored history is accepted only if it was never anchored, covers re-issued entries, and was signed before the second the restore was recorded. Only the latest restore is consulted: a lost checkpoint that only an earlier restore explains fails verification (fail closed).

