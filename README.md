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

## Development

```sh
cd python && pip install -e ".[dev]" && ruff check . && pytest
cd go && go vet ./... && go test ./...
```
