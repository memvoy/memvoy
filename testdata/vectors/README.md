# Golden vectors

Go and Python must reproduce these bytes exactly. Every key and seed here is a test-only value.

| Group | What it pins | Checked by |
|---|---|---|
| `jcs/` | RFC 8785 canonical JSON (design §5.13) | Go, Python |
| `keys/` | `mvk1` key string, HKDF purpose keys, `k<kid>:` keyed hashes (§9.1, §9.4) | Go, Python |
| `fingerprints/` | Sentence split, normalization and 16-byte fingerprints (§9.4, PC-15) | Python (the Go control plane never holds the hash key, PC-21) |
| `entry/` | Salted payload hash, entry hash, chain links (§7.2) | Go, Python |
| `merkle/` | RFC 6962 root and compact range for tree sizes 0-33 (§7.5, PC-11) | Go, Python |
| `note/` | C2SP checkpoint body signed as a C2SP signed note (Ed25519) (§7.5) | Go (`x/mod/sumdb/note`), Python |
| `signatures/` | Command signature (§14.2) and view-grant token (§12.2) | Go, Python |

Regenerate after a deliberate format change (which also needs a new `v`/`schema_version`):

```sh
python -I python/tests/vectorref.py --write
```

Checks: `python/tests/test_vectors.py` and `go/internal/vectorcheck`.
