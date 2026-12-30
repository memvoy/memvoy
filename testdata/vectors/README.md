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
| `store_ref/` | `store.ref` natural key (Mem0 stores, hosted Mem0 projects, git repos and Claude Code auto memory) and the `MEMVOY_STORE_REF` override (§5.5) | Python (SDK and connectors) |
| `sections/` | Markdown memory file sections, slugs and native ids (§9.3, file/git connector) | Python (`memvoy-hook` and the git connector) |
| `signatures/` | Command signature (§14.2) and view-grant token (§12.2), with must-fail cases | Go, Python |
| `plan_hash/` | A plan's `plan_hash` from its `plan.create` chunks (one chunk; two chunks ledgered out of order) | Go, Python |
| `residual/` | A `redact.residual` (PP7) from the redacted entry, the redact command and the erased refs: kept and dropped results, outputs, scope and run; no residual; a residual redacted again (`replaces`) | Go (`vectorcheck`, and the platform redact job), Python |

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
- a git author email (`native` purpose, the cases with `normalized`): the whole address full-case-folded
  with the Unicode 15.1.0 table in `testdata/unicode` (as the fingerprints, without NFKC), so every
  capitalisation of an address hashes alike (F16 erasure; DECISIONS 2026-12-16). Mem0 authors are exact.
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

**Store ref (§5.5, DECISIONS 2026-12-15).** `store.ref = provider ":" host_hash(endpoint) ":" native_hash(collection)`.
Computing a ref never fails and never echoes its input: whatever falls outside the subset below gives the
endpoint `unparsed` (the SDK logs one fixed warning per process).
- *provider*: Mem0 `vector_store.provider`, lowercased; `other` unless it matches `[a-z0-9_]{1,32}`.
- *collection*: `collection_name` if it is a non-empty string, else `mem0`. The ref always carries its
  `native` keyed hash (UTF-8 bytes; a name that is not valid Unicode hashes as `unparsed`), never the name.
- *endpoint*: the plain string below, hashed byte for byte with the `host` purpose key (no further
  normalization). One of `<host>:<port>/<dbname>`, `<host>:<port>`, `path:<abs>`, `default`, `unparsed`.
  - *host*: a value starting with `/` (Unix socket directory) is kept exactly; otherwise drop one trailing
    `.`, lowercase ASCII `A`-`Z` only, and wrap it in `[` `]` if it contains `:` (IPv6). Empty after that,
    or containing `,` (several hosts): `unparsed`.
  - *port*: an integer or a string of ASCII digits; leading zeros dropped; must be 1-65535, else
    `unparsed`. Absent or empty: the provider default.
  - Any `connection_string`, `url`, `host`, `port`, `dbname`, `user` or `path` string (read or not) that is
    not valid Unicode (a lone surrogate): `unparsed`. Not `git`'s `path`: only its install fallback
    reads it (and gives `unparsed` for it), so a URL the rules below parse wins whatever `path` holds.
  - *dbname*, *path*: exact. A config value that is neither absent, empty nor a string: `unparsed`.
- `pgvector`, default port 5432. If `connection_string` is a non-empty string:
  - It starts with `postgresql://` or `postgres://` (case-sensitive): a URI. Any `#` in it: `unparsed`.
    The authority runs from after `//` to the first `/`, `?` or `#`; an `@` anywhere after the authority
    means an unencoded `/ ? #` in a password: `unparsed`. Userinfo is the part before the authority's last
    `@`; its user is the part before the first `:` (the password is never read). The rest of the authority
    is `[ipv6]` (hex digits, `:` and `.` only, optionally followed by `:port`) or `host[:port]` (at most one
    `:`). The path after `/` up to `?` is the dbname. The query is `&`-separated `key=value` items (an item
    without `=`: `unparsed`); `host`, `port`, `dbname`, `user` replace the URI's values, other keys are
    ignored. The host, user, dbname and query keys and values are percent-decoded strictly (`%` plus two hex
    digits, result valid UTF-8, else `unparsed`); the port is not decoded.
  - Otherwise libpq keyword/value form: items `key=value` separated by whitespace (space, `\t`, `\n`,
    `\v`, `\f`, `\r`), with optional whitespace around `=`. A value is either single-quoted (ends at the
    next unescaped `'`) or runs to the next whitespace; in both, `\` takes the next character literally.
    An empty key, a key without `=`, an unterminated quote or a trailing `\`: `unparsed`. Later keys
    replace earlier ones; keys other than `host`, `hostaddr`, `port`, `dbname`, `user` are ignored.
    Host = `host`, else `hostaddr` (empty counts as absent).
  - A dbname containing `=` or starting with a URI prefix (libpq would expand it): `unparsed`.
  - Without a connection string: a non-null `connection_pool` gives `default` (set an override), else the
    `host`, `port`, `dbname` and `user` fields.
  - Then `<host>:<port>/<dbname>` with host default `localhost` and dbname default the user, else `postgres`.
- `qdrant`, default port 6333: a non-null `client` object gives `default` (set an override; Mem0 still
  fills in a default `path`), else `url` if a non-empty string, else `host` + `port`, else `path`, else
  `default`. A url is `scheme://authority...` (scheme `[A-Za-z][A-Za-z0-9+.-]*`) or, without `://`, an
  authority alone (`host:port`); the authority, userinfo, `@` and percent rules are those of the
  pgvector URI, a missing host is `unparsed`, and everything after the authority is dropped, giving
  `<host>:<port>`. A path gives `path:` plus the absolute, normalized path (`os.path.abspath`:
  relative to the working directory, `.` and `..` resolved, repeated `/` collapsed except a leading `//`).
- `git` (a repository; config `url` = the `origin` remote URL, collection default `files`).
  `memvoy-hook` also gives `machine`, its install id (as in `claude_memory`), and `path`, the
  repository's common git dir (`git rev-parse --git-common-dir`, symlinks resolved). With no URL, or a
  URL the rules below leave `unparsed`, the endpoint is `<machine>:path:<path>` (the path normalized
  as below): the worktrees of one repository share it and no two repositories do, so nothing is
  dropped and nothing merges. Without a valid `machine` too (a connector, or the hook without an
  install id) it is `unparsed`, never `default`. A connector cannot match such a repository's hook
  ref: set `files=<ref>` on both sides to join them. A URL with `://` has a scheme, matched case-insensitively: `file` with a path starting `/`
  gives `path:` plus the strictly percent-decoded path as a local path (below; `file:///C:/repo` is
  the drive path `C:/repo`; no other `file://` form is covered); `https` (default port 443), `http` (80), `ssh`, `git+ssh`, `ssh+git` (22)
  or `git` (9418); anything else is `unparsed`. Its authority follows the pgvector URI rules (a missing
  host is `unparsed`); the port is dropped when it is the scheme default, otherwise kept as `host:port`;
  the path runs to the first `?` or `#`. Without `://`: a URL starting with `/`, a Windows
  drive path (one ASCII letter, `:`, then `/` or `\`) or a UNC path (`\\server\share\...`) gives
  `path:` plus the local path as the `claude_memory` rule normalizes it: `posixpath.normpath` for `/`
  (a leading `//` kept), `ntpath.normpath` for drive and UNC paths with the drive letter lowercased and
  an extended-length prefix dropped, the same on every platform. Otherwise it is scp form
  `[user@]host:path`, where the part before the first `:` contains no `/` and does not start with `[`,
  the host is the text after its last `@` (non-empty),
  and the path contains no `@` (else `unparsed`, covering relative paths and `user:password@host:path`).
  The repository path is split on `/`, empty segments dropped, one `.git` suffix removed from the last
  segment; no segment left, or a segment that is empty, `.` or `..`, gives `unparsed`. Endpoint
  `<host>[:<port>]/<segments joined by "/">`, case kept, so `git@github.com:o/r.git` and
  `https://user:token@github.com/o/r` are both `github.com/o/r`. The user and password are never part of
  the endpoint. Case is kept because self-hosted servers can be case-sensitive; a hook and a connector that
  see one GitHub or GitLab repository under differently-cased URLs get different refs: set the
  `MEMVOY_STORE_REF` override (`files=<ref>`) on one side. `memvoy-hook` sends no memory events for a
  repository whose endpoint is still `unparsed` unless `files=<ref>` names it, since such repositories
  would otherwise share one ref; the run is still sent, its `run.start` with `memory_skipped:
  [{"store_kind": "git", "reason": "unparsed_store_ref"}]` so the platform can count and show it. Known limit: one UNC share written two ways gets two
  refs, since `//srv/share/r` and `file:////srv/share/r` are POSIX paths (`path://srv/share/r`) while
  `\\srv\share\r` is a Windows one; `files=<ref>` joins them.
- `mem0_platform` (hosted Mem0, Mem0 Platform; config = the `MemoryClient`, or `{host, project_id}` in the
  connector): the *collection* is `project_id` (not `collection_name`; same default and hashing rules), so
  the overrides' collection keys are project ids. The org id is not part of the ref: a project id names
  one project on the service. The endpoint comes from `host`, the client's base URL, default
  `https://api.mem0.ai`. With `://`, the scheme (any case) must be `https` (default port 443) or `http`
  (80), else `unparsed`. Without `://`, the text is an authority alone (port 443). The authority follows
  the pgvector URI rules (a missing host is `unparsed`), and everything after it is dropped. Endpoint
  `<host>:<port>`, so `https://api.mem0.ai` and `HTTPS://API.Mem0.ai:443/v1/` are both `api.mem0.ai:443`.
  An SDK wrapper must resolve the project id (`/v1/ping/`) before computing the ref when the client was
  built without one. Fail closed: a `project_id` that is absent, empty or not a string gives endpoint
  `unparsed` and collection `unparsed` (never the default collection, which would merge every such
  project, of any org, into one store); `MEMVOY_STORE_REF` is the way out. The provider name
  `mem0_platform` is reserved for the hosted client: Mem0 OSS has no vector store of that name.
- `claude_memory` (a Claude Code auto-memory directory, `memvoy-hook`; config `{machine, path}`: the
  hook's install id and the directory's absolute path, symlinks already resolved by the hook): endpoint
  `<machine>:path:<path>`. `machine` is 32 lowercase hex digits, random, made once and kept in the spill
  directory: unlike the hostname it never changes with the network (macOS) and never repeats across
  machines, so the same directory path on two machines is two stores. A lost spill directory starts a
  new store. The path is normalized the same way on every platform: a path starting with `/` by
  `posixpath.normpath` (a leading `//` is kept, three or more collapse to `/`); a Windows drive path
  (`C:\...` or `C:/...`) or UNC path (`\\server\share\...`) by `ntpath.normpath`, the drive letter
  lowercased, after dropping an extended-length prefix (`\\?\C:\...`, `\\?\UNC\server\...`). A missing
  or malformed `machine`, or any other path (relative, `C:memory`, `\\.\` device paths), gives
  `unparsed`. The hook sends nothing for a directory whose endpoint is `unparsed` unless
  `MEMVOY_STORE_REF` names it (`memory=<ref>`), since such directories would otherwise share one ref;
  the session's `run.start` carries `memory_skipped: [{"store_kind": "claude_memory", "reason":
  "unparsed_store_ref"}]` (a second `run.start` when the process already sent one for the run, since
  the platform merges a run's entries).
  The collection is always `memory` (not git's `files`, so a `files=<ref>` override for the repository
  never renames it), whatever `collection_name` says.
- Any other provider: `default`.
- *Override* (`MEMVOY_STORE_REF`, `configure(store_ref=)`, `memvoy.store_ref(override=)`, and the same
  option in connector config; set it when the agent and the connector reach the database under different
  hostnames): one trailing `\n` is dropped, then either one ref for every store or `collection=ref` pairs
  joined by `,` (collection `[\x21-\x7E]{1,128}` without `=` or `,`, no duplicates). Every ref must have
  the computed shape `^[a-z0-9_]{1,32}:k<kid>:<43 base64url>:k<kid>:<43 base64url>$` (kid 1-9999 without
  leading zeros, canonical base64url of 32 bytes). Any other whitespace or shape is invalid
  (`invalid_overrides` must be rejected). A collection without a pair uses the computed ref.
- *Side copy* (memvoy#108; a Mem0 entity index, history or messages table): the main store's ref (computed
  or override) with its provider replaced by the side kind, `mem0_entities:<host hash>:<collection hash>`;
  `store.side_of` carries the main ref.

**Sections (§9.3, DECISIONS 2026-12-15).** A memory file is split into sections; each section is one memory
with `native_id = <path> "#" <slug>`, where the path is repo-relative POSIX, as given.
- *Text*: the file bytes must be UTF-8 (`must_reject`: the file is skipped). Drop one leading U+FEFF, replace
  every `\r\n` with `\n`, then split lines on `\n` only (a lone `\r` is an ordinary character).
- *Fences*: outside a fence, a line of 0-3 spaces, then 3 or more `` ` `` or 3 or more `~`, then any text,
  opens a fence, except that a backtick fence's remaining text may not contain `` ` ``. The fence closes at a
  later line of 0-3 spaces, then at least as many of the same character, then only spaces and tabs;
  an unclosed fence runs to the end of the file. The opening and closing lines are fenced lines.
- *Headings*: a line outside a fence that is 0-3 spaces, then 1-6 `#`, then either the end of the line or
  at least one space or tab. Its text is the rest with spaces and tabs stripped from both ends, after which
  a final run of `#` that is the whole text or follows a space or tab is removed, and spaces and tabs are
  stripped from the end again (`# A #` is `A`, `# A#` is `A#`, `### ###` is empty). Nothing else is a
  heading: not Setext underlines, not `#` inside block quotes or lists, not 4-space-indented lines.
- *Sections*: each heading line through the line before the next heading of any level (level = number of
  `#`), and the preamble (lines before the first heading, level 0) when it is not empty. A section's text
  is its lines joined with `\n`, then trailing spaces, tabs and `\n` removed.
- *Slug*: the heading text with ASCII `A`-`Z` lowercased (no other case change), each space replaced by
  `-`, and every character dropped except `-`, `_` and those whose Unicode 15.1.0 general category starts
  with `L`, `M` or `N`. Repeats, in file order: the slug `""` is always taken by the preamble (present or
  not); a slug already taken becomes `<slug>-<n>` with `n` counting up from that base's last `n` (starting
  at 1) until the result is not taken. GitHub's anchors match for ASCII headings.
- *Unicode*: an implementation whose Unicode database is not 15.1.0 refuses to split (never guesses).
- *Hashes*: `content_hash` = `content` keyed hash of the section text; `native_hash` = `native` keyed hash
  of the native id (exact UTF-8, as every keyed hash). `store.ref` of the repository: provider `git` above.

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

**Plan hash (plan and prove).** `plan_hash` = lowercase hex of SHA-256(`"memvoy-plan-v1\n"` || JCS(P)). P is an
object with exactly six keys, built from a plan's `plan.create` entries as ledgered:
- `plan_kind`, `expires_at`: as on the entries (all chunks carry the same; `expires_at` is the ledgered string, byte for byte);
- `items`: every chunk's items, each exactly as ledgered, sorted by `n` (1..N);
- `counts`: chunk 1's `counts`, or `{}` when it has none;
- `refused`, `derived`: every chunk's list concatenated in chunk order (`chunk.i`), or `[]` when none has one.
Absent and empty lists hash alike. Every chunk carries the resulting `plan_hash`.
