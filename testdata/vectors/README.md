# Golden vectors

Go and Python must reproduce these bytes exactly. Every key and seed here is a test-only value.

**Implement from the rules below, not by copying `python/tests/vectorref.py`.** That file is the
generator; an SDK that shares its code would share its bugs. A new implementation passes when it
reproduces every vector and rejects every `must_reject` / `invalid_*` item.

| Group | What it pins | Checked by |
|---|---|---|
| `jcs/` | RFC 8785 canonical JSON, plus inputs that must be rejected (§5.13) | Go, Python |
| `keys/` | `mvk1` key string, HKDF purpose keys, `k<kid>:` keyed hashes (§9.1, §9.4) | Go, Python |
| `fingerprints/` | Sentence split, normalization and 16-byte fingerprints (§9.4, PC-15) | Python (the Go control plane never holds the hash key, PC-21) |
| `entry/` | Salted payload hash, entry hash, chain links, edge values (§7.2) | Go, Python |
| `merkle/` | RFC 6962 root and compact range for tree sizes 0-33 (§7.5, PC-11) | Go (plus `x/mod/sumdb/tlog`), Python |
| `note/` | C2SP checkpoint body signed as a C2SP signed note (Ed25519) (§7.5) | Go (`x/mod/sumdb/note`), Python |
| `signatures/` | Command signature (§14.2) and view-grant token (§12.2), with must-fail cases | Go, Python |

## Rules

**Canonical JSON (§5.13).** RFC 8785, applied to the raw input bytes. Reject, never repair: invalid UTF-8,
a top level that is not an object or array, duplicate object keys (at any depth), lone surrogates, NaN/Infinity,
trailing data, and **any number whose value, after rounding to the nearest binary64, is outside ±(2^53−1)**,
integer or not, however it is spelled (`9007199254740991.4` rounds to 2^53−1 and is accepted;
`9007199254740991.6` rounds to 2^53 and is rejected, as are `1e20`, `100000000000000000000` and
`9007199254740992.0`). Canonical output therefore re-canonicalizes to itself. Never canonicalize by decoding into a generic map and re-encoding (that hides
duplicates and lone surrogates).

**Hash root (`MEMVOY_HMAC_KEY`, §9.1).** Exactly `mvk1.<tenant>.<kid>.<secret>`, matched in full by
`^mvk1\.([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([1-9][0-9]{0,3})\.([A-Za-z0-9+/]{43}=)$`
(lowercase UUID tenant; kid 1-9999 in ASCII digits, no leading zero; standard padded base64 of exactly 32 bytes;
no surrounding whitespace or newline).

**Keyed hashes (§9.4).** `K = HKDF-SHA256(IKM=root, salt="memvoy/hkdf/v1", info="memvoy/v1/<purpose>/<tenant>", L=32)`;
`hash = "k<kid>:" + base64url_nopad(HMAC-SHA256(K, input))`; the `sentence` purpose keeps the first 16 bytes.
Inputs are hashed as exact UTF-8 bytes, without Unicode normalization (NFC and NFD text hash differently), except:
- `host`: drop one trailing `.`, then lowercase ASCII `A-Z` only.
- `filters`, `args`: JCS of the object. For `args`, any value that is not JSON (not null, bool, number, string,
  array or string-keyed object) is replaced by its type name as a string first (a date becomes `"date"`).

**Sentence fingerprints (§9.4, PC-15), Unicode 15.1.0.** Character classes are explicit; do not use a regex
engine's `\s` or `\d`.
- *Whitespace* = Unicode White_Space: U+0009-U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000-U+200A, U+2028,
  U+2029, U+202F, U+205F, U+3000.
- *Split*: lines on `\r\n`, `\n`, `\r`, U+2028, U+2029. In each line, remove one leading bullet: optional
  whitespace, then one of `- * + • ‣ ◦ ▪ ·` or 1-3 ASCII digits `[0-9]` followed by `.` or `)`, then at least one
  whitespace. Then split after any of `. ! ? 。 ！ ？` when whitespace follows (the whitespace is dropped).
- *Normalize* each piece: NFKC (Unicode 15.1.0), then full case folding (statuses C and F of Unicode 15.1.0
  `CaseFolding.txt`, vendored in `testdata/unicode/casefold-15.1.0.txt` under the Unicode License v3 in
  `testdata/unicode/LICENSE`; any package that ships the table ships that licence with it); the result is not re-normalized. Then
  replace each run of whitespace with one space, then strip from both ends every character in
  ``space " ' “ ” ‘ ’ „ « » ‹ › ( ) [ ] { } < > . , ; : ! ? 。``.
- *Keep* pieces with at least 12 code points; drop a piece whose fingerprint was already seen in this text;
  stop after 256.
- *Fingerprint* = HMAC-SHA256(K_sentence, UTF-8 of the normalized piece), first 16 bytes.
- Pin Unicode 15.1.0 regardless of the runtime (Python: `unicodedata2==15.1.0` for NFKC and the vendored
  case-fold table, not `str.casefold`).

**Entries (§7.2).** `payload_hash = SHA-256(0x02 ‖ salt ‖ JCS(payload))`,
`entry_hash = SHA-256(0x00 ‖ JCS(entry_object))`, `prev_hash` of seq 0 = 64 zeros, `at` is UTC with exactly six
fractional digits, `refs` sorted and unique.

**Merkle (§7.5).** RFC 6962 over the stored `entry_hash` values as leaf hashes (no second leaf hashing);
interior = `SHA-256(0x01 ‖ left ‖ right)`; empty root = `SHA-256("")`; compact range = perfect-subtree roots,
largest first. A checkpoint's root line equals the root at its tree size and its `chain` line equals the
entry hash of seq `size−1`.

**Signatures (§12.2, §14.2).** Ed25519. Signatures and grant parts are base64url without padding, decoded
strictly (no padding, no standard alphabet, canonical trailing bits). Command: sign
`"memvoy-command-v1\n" ‖ JCS(command)`. Grant token: `base64url(body) "." base64url(sig)` with
`sig` over `"memvoy-view-grant-v1\n" ‖ body`; a verifier checks the signature over the raw decoded body
bytes, then rejects the token unless those bytes are already JCS.

Regenerate after a deliberate format change (which also needs a new `v`/`schema_version`):

```sh
python -I python/tests/vectorref.py --write
```

Checks: `python/tests/test_vectors.py` and `go/internal/vectorcheck`.
