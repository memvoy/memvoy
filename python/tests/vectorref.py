"""Reference implementation for the golden vectors in testdata/vectors (issue #2).

Deliberately small and stdlib-first, so it can be read against the design:
§5.13 (JCS), §7.2 (payload/entry hash), §7.5 (Merkle root, C2SP signed note),
§9.4 (HKDF purpose keys, keyed hashes, sentence fingerprints), §12.2 and §14.2
(grant and command signatures). The SDK's own implementation (M0.3) must match
the vector files, not this module.

    python -I python/tests/vectorref.py --write   # regenerate testdata/vectors
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pathlib
import re
import sys
import urllib.parse

import rfc8785
import unicodedata2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = pathlib.Path(__file__).resolve().parents[2]
VECTORS = ROOT / "testdata" / "vectors"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# --- §5.13 canonical JSON -------------------------------------------------------------


def jcs(obj) -> bytes:
    return rfc8785.dumps(obj)


def _no_duplicates(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate object key")
        d[k] = v
    return d


def _no_constants(name):
    raise ValueError("NaN/Infinity are not JSON")


MAX_SAFE = 2**53 - 1


def _bounded_float(s: str) -> float:
    x = float(s)
    if not abs(x) <= MAX_SAFE:  # also catches inf (1e400) and nan
        raise ValueError("number outside ±(2^53-1)")
    return x


def jcs_bytes(raw: bytes) -> bytes:
    """Canonicalize raw JSON bytes, rejecting what JCS would silently change (5.13).

    The top level must be an object or array. Every number, integer or not, must have
    |x| <= 2^53-1 after rounding to the nearest binary64: the rule is by value, not spelling."""
    text = raw.decode("utf-8")  # invalid UTF-8 -> UnicodeDecodeError
    if text.lstrip(" \t\r\n")[:1] not in ("{", "["):
        raise ValueError("top level must be an object or array")
    obj = json.loads(
        text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants, parse_float=_bounded_float
    )
    return rfc8785.dumps(obj)  # lone surrogates and |int| > 2^53-1 raise here


# --- §9.4 keys, keyed hashes, fingerprints ---------------------------------------------


MVK1 = re.compile(
    r"mvk1\.([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([1-9][0-9]{0,3})\.([A-Za-z0-9+/]{43}=)"
)


def parse_mvk1(s: str) -> tuple[str, int, bytes]:
    """MEMVOY_HMAC_KEY = mvk1.<tenant>.<kid>.<base64 secret> (design 9.1), parsed strictly:
    lowercase UUID tenant, kid 1-9999 without leading zero, standard padded base64 of 32 bytes."""
    m = MVK1.fullmatch(s)
    if not m:
        raise ValueError("bad key")
    return m.group(1), int(m.group(2)), base64.b64decode(m.group(3), validate=True)


def normalize_host(host: str) -> str:
    """Hostnames are ASCII-lowercased and lose one trailing dot before host hashing."""
    host = host[:-1] if host.endswith(".") else host
    return host.translate({c: c + 32 for c in range(ord("A"), ord("Z") + 1)})


def jsonable(v):
    """Tool arguments for args_hash: non-JSON values become their type name (design 9.4)."""
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict) and all(isinstance(k, str) for k in v):
        return {k: jsonable(x) for k, x in v.items()}
    return type(v).__name__


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()  # RFC 5869 extract
    okm, t, i = b"", b"", 1
    while len(okm) < length:  # RFC 5869 expand
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm, i = okm + t, i + 1
    return okm[:length]


def purpose_key(root: bytes, purpose: str, tenant: str) -> bytes:
    return hkdf_sha256(root, b"memvoy/hkdf/v1", f"memvoy/v1/{purpose}/{tenant}".encode())


def keyed_hash(key: bytes, kid: int, data: bytes, n: int = 32) -> str:
    return f"k{kid}:" + b64u(hmac.new(key, data, hashlib.sha256).digest()[:n])


UNICODE_VERSION = "15.1.0"
assert unicodedata2.unidata_version == UNICODE_VERSION
# Unicode White_Space, listed explicitly (Python's \s differs, e.g. at U+001C-U+001F).
WS = "[\t\n\x0b\x0c\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]"
LINE_BREAKS = re.compile(r"\r\n|[\n\r\u2028\u2029]")
BULLET = re.compile(WS + r"*(?:[-*+\u2022\u2023\u25e6\u25aa\u00b7]|[0-9]{1,3}[.)])" + WS + "+")
SENTENCE_END = re.compile(r"(?<=[.!?\u3002\uff01\uff1f])" + WS + "+")
WS_RUN = re.compile(WS + "+")
STRIP = " \"'\u201c\u201d\u2018\u2019\u201e\u00ab\u00bb\u2039\u203a()[]{}<>.,;:!?\u3002"
MIN_CHARS, MAX_SENTENCES = 12, 256


def _load_casefold() -> dict[int, str]:
    table = {}
    for line in (
        (ROOT / "testdata" / "unicode" / "casefold-15.1.0.txt").read_text(encoding="utf-8").splitlines()
    ):
        if line and not line.startswith("#"):
            cp, to = line.split("; ")
            table[int(cp, 16)] = "".join(chr(int(x, 16)) for x in to.split())
    return table


CASEFOLD = _load_casefold()


def casefold(s: str) -> str:
    return "".join(CASEFOLD.get(ord(c), c) for c in s)


def split_sentences(text: str) -> list[str]:
    out = []
    for line in LINE_BREAKS.split(text):
        m = BULLET.match(line)
        line = line[m.end() :] if m else line
        out.extend(SENTENCE_END.split(line))
    return out


def normalize(s: str) -> str:
    s = casefold(unicodedata2.normalize("NFKC", s))
    s = WS_RUN.sub(" ", s)
    return s.strip(STRIP)


def fingerprints(key: bytes, kid: int, text: str) -> tuple[list[str], list[str]]:
    kept, fps, seen = [], [], set()
    for raw in split_sentences(text):
        n = normalize(raw)
        if len(n) < MIN_CHARS:
            continue
        fp = keyed_hash(key, kid, n.encode(), 16)
        if fp in seen:
            continue
        seen.add(fp)
        kept.append(n)
        fps.append(fp)
        if len(fps) == MAX_SENTENCES:
            break
    return kept, fps


# --- §7.2 entry and payload hashes -----------------------------------------------------


def payload_hash(salt: bytes, payload: bytes) -> bytes:
    return sha256(b"\x02" + salt + payload)


def entry_hash(entry_object: dict) -> bytes:
    return sha256(b"\x00" + jcs(entry_object))


# --- §7.5 Merkle root (RFC 6962) and compact range ---------------------------------------


def node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)  # largest power of two < n
    return node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def compact_range(leaves: list[bytes]) -> list[bytes]:
    out, start, n = [], 0, len(leaves)
    for bit in reversed(range(64)):
        size = 1 << bit
        if n & size:
            out.append(merkle_root(leaves[start : start + size]))
            start += size
    return out


def root_from_range(rng: list[bytes]) -> bytes:
    if not rng:
        return sha256(b"")
    r = rng[-1]
    for h in reversed(rng[:-1]):
        r = node(h, r)
    return r


# --- §7.5 C2SP signed note, §12.2 / §14.2 signatures --------------------------------------


def ed25519(seed: bytes) -> tuple[Ed25519PrivateKey, bytes]:
    k = Ed25519PrivateKey.from_private_bytes(seed)
    return k, k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def note_key_id(name: str, pub: bytes) -> bytes:
    return sha256(name.encode() + b"\n" + b"\x01" + pub)[:4]


def verifier_key(name: str, pub: bytes) -> str:
    prefixed = b"\x01" + pub
    return f"{name}+{note_key_id(name, pub).hex()}+{b64(prefixed)}"


def sign_note(seed: bytes, name: str, body: str) -> str:
    k, pub = ed25519(seed)
    sig = k.sign(body.encode())
    return f"{body}\n— {name} {b64(note_key_id(name, pub) + sig)}\n"


def checkpoint_body(origin: str, size: int, root: bytes, head: bytes, time: str) -> str:
    return f"{origin}\n{size}\n{b64(root)}\nchain {head.hex()}\ntime {time}\n"


def sign_command(seed: bytes, command: dict) -> str:
    return b64u(ed25519(seed)[0].sign(b"memvoy-command-v1\n" + jcs(command)))


def grant_token(seed: bytes, body: dict) -> str:
    sig = ed25519(seed)[0].sign(b"memvoy-view-grant-v1\n" + jcs(body))
    return b64u(jcs(body)) + "." + b64u(sig)


# --- vector generation ------------------------------------------------------------------

TENANT = "6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b"
TEST_ROOT = sha256(b"memvoy golden vectors: hash root (test only)")
LEDGER_SEED = sha256(b"memvoy golden vectors: ledger key (test only)")
COMMAND_SEED = sha256(b"memvoy golden vectors: command key (test only)")
GRANT_SEED = sha256(b"memvoy golden vectors: grant key (test only)")

JCS_CASES = [
    ("empty-object", "{}"),
    (
        "key-order-utf16",
        '{"\\u20ac":"euro","\\r":"cr","1":"one","\\ud83d\\ude00":"smiley","\\u0080":"c1","\\u00f6":"o"}',
    ),
    ("nested", '{"b":[3,{"z":1,"a":[true,false,null]}],"a":{"y":"","x":{}}}'),
    (
        "numbers",
        "[0,-0,1,-1,4.5,0.1,1e-7,1E-7,333333333.33333329,9007199254740991,-9007199254740991,9007199254740990.0,1e15,0.000001,0.30000000000000004]",
    ),
    (
        "string-escapes",
        '["\\u0000\\u001f\\u007f","\\"\\\\/","\\b\\f\\n\\r\\t","\\u2028\\u2029","\\u00e9\\u0301"]',
    ),
    ("whitespace", ' { "b" : 2 ,\n "a" : 1 } '),
    (
        "memvoy-entry",
        json.dumps(
            {
                "v": 1,
                "tenant": TENANT,
                "seq": 1234567,
                "schema_version": 1,
                "refs": ["01JF2ZK0A1B2C3D4E5F6G7H8J9", "01JF3Q8M2N4P6R8T0V2X4Z6B8D"],
                "prev_hash": "0" * 64,
                "payload_hash": "f" * 64,
                "kind": "memory.write",
                "at": "2026-12-12T15:02:14.131250Z",
                "alg": "sha256",
            },
            indent=1,
        ),
    ),
    ("rounds-into-range", "[9007199254740991.4]"),
]

JCS_REJECT = [
    ("duplicate-key", b'{"a":1,"a":2}'),
    ("nested-duplicate-key", b'{"x":[{"k":1,"k":1}]}'),
    ("lone-surrogate", b'["\\ud800"]'),
    ("integer-above-2^53", b"[9007199254740992]"),
    ("integer-below-minus-2^53", b"[-9007199254740992]"),
    ("float-above-2^53", b"[9007199254740992.0]"),
    ("exponent-above-2^53-1e20", b"[1e20]"),
    ("exponent-above-2^53-1E21", b"[1E21]"),
    ("exponent-above-2^53-1e30", b"[1e30]"),
    ("long-float-literal", b"[123456789012345680000.0]"),
    ("canonical-spelling-of-1e20", b"[100000000000000000000]"),
    ("rounds-above-2^53-1", b"[9007199254740991.6]"),
    ("top-level-string", b'"CANARY"'),
    ("top-level-number", b"1"),
    ("top-level-null", b"null"),
    ("top-level-true", b"true"),
    ("float-overflow", b"[1e400]"),
    ("nan", b"[NaN]"),
    ("infinity", b"[Infinity]"),
    ("invalid-utf8", b'["\xff"]'),
    ("trailing-data", b"{} {}"),
]

LS, NEL, RS = "\u2028", "\u0085", "\u001e"
FP_CASES = [
    ("simple", "CANARY first sentence here. CANARY second sentence here!"),
    ("short-dropped", "Too short. CANARY this sentence is long enough."),
    (
        "bullets",
        "- CANARY bullet one is long\n* CANARY bullet two is long\n1. CANARY numbered item long\n2) CANARY numbered two long\n• CANARY round bullet item",
    ),
    ("bullet-needs-space", "-CANARY dash without a space\n1.CANARY number without a space"),
    ("non-ascii-digit-numbering", "١. CANARY arabic-indic numbered\n１. CANARY fullwidth numbered"),
    ("normalize", "  “CANARY  Mixed\tCASE   Sentence”!!  "),
    ("nfkc-casefold", "CANARY ＦＵＬＬＷＩＤＴＨ and Straße text"),
    ("nfkc-then-casefold-not-renormalized", "CANARY İstanbul and ǰournal"),
    ("unicode-15-sensitive", "CANARY cyrillic \U0001e030 and glagolitic Ⱟ letters"),
    (
        "cjk-and-breaks",
        "CANARY 文章のひとつめです。 CANARY second line follows\r\nCANARY third line"
        + LS
        + "CANARY fourth after LS\rCANARY fifth after CR",
    ),
    ("nel-is-space-not-break", "CANARY before nel" + NEL + "after nel continues"),
    ("record-separator-is-not-whitespace", "CANARY first one here." + RS + "CANARY second one here"),
    (
        "length-boundary-code-points",
        "\U0001f600\U0001f600\U0001f600\U0001f600\U0001f600\U0001f600 abcd. \U0001f600\U0001f600\U0001f600\U0001f600\U0001f600\U0001f600 abcde.",
    ),
    ("duplicates", "CANARY repeated sentence. canary   REPEATED sentence! CANARY another sentence."),
    ("brackets", "(CANARY [bracketed] sentence)... <CANARY angle sentence>"),
    ("no-sentence-break-without-space", "CANARY v1.2.3 is the version.Next part is glued"),
    ("whitespace-only", " \t\u3000\n\u2028 "),
    (
        "more-bullets",
        "‣ CANARY triangular bullet item\n◦ CANARY white bullet item here\n▪ CANARY small square bullet\n· CANARY middle dot bullet item",
    ),
    ("empty", ""),
]

TENANT2 = "0b8e2c4d-5f6a-4b7c-8d9e-0f1a2b3c4d5e"
TEST_ROOT2 = sha256(b"memvoy golden vectors: hash root kid 2 (test only)")


def _url_secret() -> bytes:
    for i in range(1000):
        s = sha256(b"url" + bytes([i % 256, i // 256]))
        if any(c in b64(s) for c in "+/"):
            return s
    raise AssertionError


def gen_keys() -> dict:
    key_string = f"mvk1.{TENANT}.1.{b64(TEST_ROOT)}"
    key2 = f"mvk1.{TENANT}.2.{b64(TEST_ROOT2)}"
    tenant, kid, root = parse_mvk1(key_string)
    purposes = ["content", "sentence", "query", "filters", "native", "args", "host", "subject", "attr"]
    k = {p: purpose_key(root, p, tenant) for p in purposes}
    k2 = purpose_key(TEST_ROOT2, "content", TENANT)
    kt2 = purpose_key(root, "content", TENANT2)

    def h(purpose, text, key=None, kid_=1, n=32, **extra):
        data = text.encode("utf-8")
        return {
            "purpose": purpose,
            "input": text,
            **extra,
            "hash": keyed_hash(key or k[purpose], kid_, data, n),
        }

    args_in = {
        "ticket": "CANARY T-1",
        "when": __import__("datetime").date(2026, 12, 12),
        "ids": (1, 2),
        "opts": {"x": None},
    }
    args = jsonable(args_in)
    filters = {"b": [1, 2], "a": "CANARY filter"}
    host_raw = "Build-01.Example.COM."
    hashes = [
        h("content", "CANARY memory text é中"),
        h("content", "CANARY café", note="NFC input"),
        h("content", "CANARY café", note="NFD input: different bytes, different hash (no normalization)"),
        h("content", ""),
        h("query", "CANARY query"),
        h("native", "jane@example.com"),
        h("subject", "jane@example.com"),
        h("attr", "diet", note="attribute key"),
        h("attr", "vegetarian", note="attribute value"),
        h(
            "sentence",
            "canary this sentence is long enough",
            n=16,
            note="normalized sentence, 16-byte fingerprint",
        ),
        {
            "purpose": "host",
            "input": host_raw,
            "normalized": normalize_host(host_raw),
            "hash": keyed_hash(k["host"], 1, normalize_host(host_raw).encode()),
        },
        {
            "purpose": "filters",
            "input_json": filters,
            "jcs": jcs(filters).decode(),
            "hash": keyed_hash(k["filters"], 1, jcs(filters)),
        },
        {
            "purpose": "args",
            "input_description": "{'ticket': 'CANARY T-1', 'when': datetime.date(2026, 12, 12), 'ids': (1, 2), 'opts': {'x': None}}",
            "input_json": args,
            "jcs": jcs(args).decode(),
            "hash": keyed_hash(k["args"], 1, jcs(args)),
            "note": "non-JSON values (here a date) become their type name; tuples become arrays",
        },
        {
            "purpose": "content",
            "hmac_key": key2,
            "input": "CANARY memory text",
            "hash": keyed_hash(k2, 2, b"CANARY memory text"),
            "note": "kid 2: k2: prefix and a different root",
        },
        {
            "purpose": "content",
            "tenant": TENANT2,
            "input": "CANARY memory text",
            "hash": keyed_hash(kt2, 1, b"CANARY memory text"),
            "note": "same root, second tenant: different purpose key",
        },
    ]
    root_b64 = b64(TEST_ROOT)
    return {
        "description": "Design 9.1/9.4: mvk1 key string (strict), HKDF-SHA256 purpose keys, keyed hashes k<kid>:base64url(HMAC-SHA256). Test keys only.",
        "hmac_key": key_string,
        "parsed": {"tenant": tenant, "kid": kid, "root_hex": root.hex()},
        "hkdf": {"salt": "memvoy/hkdf/v1", "info_format": "memvoy/v1/<purpose>/<tenant>", "length": 32},
        "purpose_keys": [{"purpose": p, "key_hex": k[p].hex()} for p in purposes]
        + [{"purpose": "content", "tenant": TENANT2, "key_hex": kt2.hex()}],
        "keyed_hashes": hashes,
        "invalid_hmac_keys": [
            {"why": "wrong tag", "key": f"mvk2.{TENANT}.1.{root_b64}"},
            {"why": "kid 0", "key": f"mvk1.{TENANT}.0.{root_b64}"},
            {"why": "kid with leading zero", "key": f"mvk1.{TENANT}.01.{root_b64}"},
            {"why": "kid over 4 digits", "key": f"mvk1.{TENANT}.10000.{root_b64}"},
            {"why": "non-ASCII digit kid", "key": f"mvk1.{TENANT}.١.{root_b64}"},
            {"why": "uppercase tenant", "key": f"mvk1.{TENANT.upper()}.1.{root_b64}"},
            {"why": "empty tenant", "key": f"mvk1..1.{root_b64}"},
            {"why": "unpadded secret", "key": f"mvk1.{TENANT}.1.{root_b64.rstrip('=')}"},
            {
                "why": "url-safe base64 secret",
                "key": f"mvk1.{TENANT}.1.{base64.urlsafe_b64encode(_url_secret()).decode()}",
            },
            {"why": "16-byte secret", "key": f"mvk1.{TENANT}.1.{b64(TEST_ROOT[:16])}"},
            {"why": "five segments", "key": f"mvk1.{TENANT}.1.{root_b64}.x"},
            {"why": "three segments", "key": f"mvk1.{TENANT}.1"},
            {"why": "trailing newline", "key": f"mvk1.{TENANT}.1.{root_b64}\n"},
            {"why": "leading space", "key": f" mvk1.{TENANT}.1.{root_b64}"},
        ],
    }


def gen_fingerprints() -> dict:
    tenant, kid, root = parse_mvk1(gen_keys()["hmac_key"])
    key = purpose_key(root, "sentence", tenant)
    cases = []
    for name, text in FP_CASES:
        kept, fps = fingerprints(key, kid, text)
        cases.append(
            {"name": name, "text": text, "sentences": kept, "lengths": [len(x) for x in kept], "fps": fps}
        )
    long = " ".join(f"CANARY sentence number {i:04d}." for i in range(300))
    kept, fps = fingerprints(key, kid, long)
    cases.append(
        {"name": "cap-256", "text": long, "sentences_count": len(kept), "first": fps[0], "last": fps[-1]}
    )
    # Duplicates do not count toward the cap: 300 distinct sentences, each written twice.
    doubled = " ".join(
        f"CANARY sentence number {i:04d}. CANARY SENTENCE  number {i:04d}!" for i in range(300)
    )
    kept, fps = fingerprints(key, kid, doubled)
    cases.append(
        {
            "name": "cap-256-after-dedupe",
            "text": doubled,
            "sentences_count": len(kept),
            "first": fps[0],
            "last": fps[-1],
        }
    )
    return {
        "description": "Design 9.4 / PC-15 sentence fingerprints; exact rules in testdata/vectors/README.md. Python and future SDKs only (the Go control plane never holds the hash key, PC-21).",
        "unicode_version": UNICODE_VERSION,
        "hmac_key": gen_keys()["hmac_key"],
        "cases": cases,
    }


def gen_jcs() -> dict:
    cases = []
    for name, text in JCS_CASES:
        out = jcs_bytes(text.encode())
        cases.append({"name": name, "input": text, "canonical": out.decode(), "sha256": sha256(out).hex()})
    rejects = []
    for name, raw in JCS_REJECT:
        try:
            jcs_bytes(raw)
        except (ValueError, UnicodeDecodeError, rfc8785.CanonicalizationError):
            rejects.append({"name": name, "input_b64": b64(raw)})
        else:
            raise AssertionError(f"{name} was accepted")
    return {
        "description": "RFC 8785 canonical JSON (design 5.13). 'input' is JSON text; 'canonical' is the UTF-8 output. Every 'must_reject' input (raw bytes, base64) must fail: implementations canonicalize the raw bytes, never a re-marshalled generic map.",
        "cases": cases,
        "must_reject": rejects,
    }


def chain(n: int) -> list[dict]:
    """A synthetic ledger: n entries with salted payloads, chained per design 7.2."""
    kinds = ["producer.batch", "memory.write", "memory.read", "tool.action", "audit.view_content"]
    prev, out = bytes(32), []
    for seq in range(n):
        payload = {
            "kind": kinds[seq % len(kinds)],
            "seq_hint": seq,
            "ok": seq % 2 == 0,
            "score": round(0.1 * seq, 6),
            "refs": ["01JF2ZK0A1B2C3D4E5F6G7H8J9"],
        }
        out.append(
            _entry(
                seq,
                payload["kind"],
                prev,
                payload,
                sorted({"01JF3Q8M2N4P6R8T0V2X4Z6B8D", f"01JF3Q8M2N4P6R8T0V2X4Z{seq % 10}B8D"}),
                f"2026-12-12T15:02:{seq % 60:02d}.{seq:06d}Z",
            )
        )
        prev = bytes.fromhex(out[-1]["entry_hash"])
    return out


def _entry(seq, kind, prev, payload, refs, at):
    salt = sha256(b"salt" + seq.to_bytes(8, "big"))
    pbytes = jcs(payload)
    entry = {
        "alg": "sha256",
        "at": at,
        "kind": kind,
        "payload_hash": payload_hash(salt, pbytes).hex(),
        "prev_hash": prev.hex(),
        "refs": refs,
        "schema_version": 1,
        "seq": seq,
        "tenant": TENANT,
        "v": 1,
    }
    return {
        "entry": entry,
        "entry_jcs": jcs(entry).decode(),
        "entry_hash": entry_hash(entry).hex(),
        "salt_b64": b64(salt),
        "payload_jcs": pbytes.decode(),
    }


def gen_entry() -> dict:
    prev = sha256(b"some earlier entry")
    extra = [
        _entry(
            41,
            "gap",
            prev,
            {"kind": "gap", "reason": "seq_hole", "count_exact": 3},
            [],
            "2026-12-12T15:10:00.000000Z",
        ),
        _entry(
            9007199254740990,
            "tool.action",
            prev,
            {"big": 9007199254740991, "f": 1e15, "g": 0.30000000000000004},
            ["01JF2ZK0A1B2C3D4E5F6G7H8J9"],
            "2026-12-31T23:59:59.999999Z",
        ),
    ]
    return {
        "description": "Design 7.2: payload_hash = SHA-256(0x02||salt||JCS(payload)); entry_hash = SHA-256(0x00||JCS(entry_object)); prev_hash of seq 0 is 64 zeros. 'entries' form a chain from seq 0; 'standalone' entries test edge values (gap kind, empty refs, seq near 2^53-1, 1e21 and 0.30000000000000004 in a payload).",
        "entries": chain(5),
        "standalone": extra,
    }


def gen_merkle() -> dict:
    leaves = [bytes.fromhex(e["entry_hash"]) for e in chain(33)]
    sizes = list(range(0, 34))
    trees = []
    for n in sizes:
        rng = compact_range(leaves[:n])
        root = merkle_root(leaves[:n])
        assert root_from_range(rng) == root
        trees.append({"size": n, "root": root.hex(), "compact_range": [h.hex() for h in rng]})
    return {
        "description": "RFC 6962 Merkle root over entry_hash leaves (no extra leaf hashing); interior = SHA-256(0x01||l||r); empty root = SHA-256(''). Compact range = perfect-subtree roots, left to right (design 7.5, PC-11).",
        "leaves": [h.hex() for h in leaves],
        "trees": trees,
    }


def gen_note() -> dict:
    name = "memvoy-ledger-202612"
    _, pub = ed25519(LEDGER_SEED)
    entries = chain(33)
    leaves = [bytes.fromhex(e["entry_hash"]) for e in entries]
    origin = f"memvoy.local/01JF2Q0H8ZK4M1T2W3X4Y5Z6A7/{TENANT}"
    cps = []
    for n in (1, 5, 33):
        body = checkpoint_body(origin, n, merkle_root(leaves[:n]), leaves[n - 1], "2026-12-12T15:02:15Z")
        cps.append({"tree_size": n, "body": body, "note": sign_note(LEDGER_SEED, name, body)})
    good = cps[-1]["note"]
    return {
        "description": "C2SP tlog-checkpoint body signed as a C2SP signed note with Ed25519 (design 7.5). Test key only.",
        "key": {
            "name": name,
            "seed_hex": LEDGER_SEED.hex(),
            "public_hex": pub.hex(),
            "key_id_hex": note_key_id(name, pub).hex(),
            "verifier_key": verifier_key(name, pub),
        },
        "checkpoints": cps,
        "invalid_notes": [
            {"why": "tree size changed", "note": good.replace("\n33\n", "\n34\n", 1)},
            {
                "why": "chain extension changed",
                "note": good.replace("chain " + leaves[32].hex(), "chain " + leaves[31].hex()),
            },
            {
                "why": "signed by another key with the same name",
                "note": sign_note(COMMAND_SEED, name, cps[-1]["body"]),
            },
        ],
    }


SIG = re.compile(r"[A-Za-z0-9_-]{86}")


def b64u_strict(s: str) -> bytes:
    """base64url without padding, canonical encoding only."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(raw) != s:
        raise ValueError("non-canonical base64url")
    return raw


def verify_command(pub: bytes, command: dict, signature: str) -> bool:
    if not SIG.fullmatch(signature):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(
            b64u_strict(signature), b"memvoy-command-v1\n" + jcs(command)
        )
    except InvalidSignature:
        return False
    return True


def open_grant(pub: bytes, token: str):
    """Verify the signature over the raw body bytes, then require those bytes to be JCS."""
    parts = token.split(".")
    if len(parts) != 2 or not SIG.fullmatch(parts[1]):
        return None
    try:
        body, sig = b64u_strict(parts[0]), b64u_strict(parts[1])
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, b"memvoy-view-grant-v1\n" + body)
        if jcs_bytes(body) != body:
            return None
    except (ValueError, InvalidSignature):
        return None
    return json.loads(body)


def gen_signatures() -> dict:
    ck, cpub = ed25519(COMMAND_SEED)
    gk, gpub = ed25519(GRANT_SEED)
    command = json.loads((ROOT / "testdata/schemas/command/valid-14.2-example.json").read_text())
    grant = json.loads((ROOT / "testdata/schemas/view-grant/valid-memory.json").read_text())
    sig = sign_command(COMMAND_SEED, command)
    token = grant_token(GRANT_SEED, grant)
    body_b64, gsig = token.split(".")
    loose = json.dumps(grant).encode()  # valid JSON, not JCS
    bad_commands = [
        {"why": "command changed after signing", "command": dict(command, kind="erase"), "signature": sig},
        {
            "why": "signed by the grant key",
            "command": command,
            "signature": sign_command(GRANT_SEED, command),
        },
        {"why": "padded base64url", "command": command, "signature": sig + "=="},
        {
            "why": "standard base64 alphabet",
            "command": command,
            "signature": b64(base64.urlsafe_b64decode(sig + "==")),
        },
    ]
    bad_tokens = [
        {
            "why": "body changed after signing",
            "token": b64u(jcs(dict(grant, purpose="hash_check"))) + "." + gsig,
        },
        {
            "why": "signed by the command key",
            "token": body_b64 + "." + b64u(ck.sign(b"memvoy-view-grant-v1\n" + jcs(grant))),
        },
        {"why": "padded signature", "token": token + "=="},
        {
            "why": "validly signed but body is not JCS",
            "token": b64u(loose) + "." + b64u(gk.sign(b"memvoy-view-grant-v1\n" + loose)),
        },
        {"why": "three parts", "token": token + ".x"},
    ]
    assert verify_command(cpub, command, sig) and open_grant(gpub, token) == grant
    assert not any(verify_command(cpub, c["command"], c["signature"]) for c in bad_commands)
    assert not any(open_grant(gpub, t["token"]) for t in bad_tokens)
    return {
        "description": "Command: Ed25519 over 'memvoy-command-v1\\n'||JCS(command), base64url without padding (14.2). View grant token: base64url(JCS(body)) '.' base64url(Ed25519 over 'memvoy-view-grant-v1\\n'||body) (12.2); verifiers check the signature over the raw body bytes, then require them to be JCS. Every invalid_* item must be rejected. Test keys only.",
        "command": {
            "seed_hex": COMMAND_SEED.hex(),
            "public_hex": cpub.hex(),
            "key_name": "memvoy-command-202612",
            "command": command,
            "jcs": jcs(command).decode(),
            "signature": sig,
        },
        "view_grant": {"seed_hex": GRANT_SEED.hex(), "public_hex": gpub.hex(), "body": grant, "token": token},
        "invalid_commands": bad_commands,
        "invalid_grant_tokens": bad_tokens,
    }


# ---- store.ref (design 5.5, DECISIONS 2026-12-15) ------------------------------------------------
STORE_REF_CASES = [
    (
        "pgvector-fields",
        "pgvector",
        {"host": "DB.Example.com", "port": 5433, "dbname": "agents", "collection_name": "memories"},
        None,
    ),
    ("pgvector-defaults", "pgvector", {"collection_name": "mem0"}, None),
    (
        "pgvector-url",
        "pgvector",
        {
            "connection_string": "postgresql://u:CANARY-pw@db.example.com:5433/agents?sslmode=require",
            "collection_name": "memories",
        },
        None,
    ),
    (
        "pgvector-url-default-port",
        "pgvector",
        {"connection_string": "postgres://db.example.com/agents", "collection_name": "memories"},
        None,
    ),
    (
        "pgvector-libpq",
        "pgvector",
        {
            "connection_string": "host=db.example.com port=5433 dbname=agents user=u password=CANARY-pw",
            "collection_name": "memories",
        },
        None,
    ),
    (
        "pgvector-ipv6",
        "pgvector",
        {"host": "::1", "port": 5432, "dbname": "agents", "collection_name": "memories"},
        None,
    ),
    ("pgvector-pool", "pgvector", {"connection_pool": "<pool object>", "collection_name": "memories"}, None),
    (
        "qdrant-url",
        "qdrant",
        {"url": "https://Qdrant.Example.com:6334/api?x=1", "collection_name": "memories"},
        None,
    ),
    ("qdrant-url-default-port", "qdrant", {"url": "http://qdrant", "collection_name": "memories"}, None),
    ("qdrant-host", "qdrant", {"host": "qdrant", "port": 6333, "collection_name": "memories"}, None),
    ("qdrant-path", "qdrant", {"path": "/tmp/qdrant", "collection_name": "mem0"}, None),
    ("other-provider", "chroma", {"host": "chroma", "collection_name": "memories"}, None),
    ("provider-not-a-token", "My Store!", {"collection_name": "memories"}, None),
    ("collection-with-space", "pgvector", {"host": "db", "collection_name": "CANARY team memories"}, None),
    ("collection-missing", "pgvector", {"host": "db"}, None),
    (
        "override-single",
        "pgvector",
        {"host": "localhost", "collection_name": "memories"},
        "pgvector:prod-db:memories",
    ),
    (
        "override-by-collection",
        "pgvector",
        {"host": "localhost", "collection_name": "memories"},
        "other=x:1,memories=pgvector:prod-db:memories",
    ),
    (
        "override-other-collection",
        "pgvector",
        {"host": "localhost", "collection_name": "memories"},
        "other=x:1",
    ),
]
STORE_REF_BAD_OVERRIDES = ["has space", "a=b=c", "a=", "=x", "a=x,a=y", "x,y", "a=ok,b"]


def _ref_endpoint(provider: str, cfg: dict) -> str:
    def hp(host, port):
        host = host.lower()
        return ("[" + host + "]" if ":" in host else host) + ":" + str(port)

    if provider == "pgvector":
        dsn = cfg.get("connection_string")
        if dsn and "://" in dsn:
            u = urllib.parse.urlsplit(dsn)
            return hp(u.hostname or "localhost", u.port or 5432) + "/" + (u.path[1:] or "postgres")
        if dsn:
            kv = dict(x.split("=", 1) for x in dsn.split() if "=" in x)
            return hp(kv.get("host", "localhost"), kv.get("port", 5432)) + "/" + kv.get("dbname", "postgres")
        if cfg.get("connection_pool") is not None:
            return "default"
        return (
            hp(cfg.get("host") or "localhost", cfg.get("port") or 5432)
            + "/"
            + (cfg.get("dbname") or "postgres")
        )
    if provider == "qdrant":
        if cfg.get("url"):
            u = urllib.parse.urlsplit(cfg["url"])
            return hp(u.hostname, u.port or 6333)
        if cfg.get("host"):
            return hp(cfg["host"], cfg.get("port") or 6333)
        return "path:" + cfg["path"] if cfg.get("path") else "default"
    return "default"


def ref_store_ref(provider: str, cfg: dict, override: str | None, root: bytes, kid: int, tenant: str) -> str:
    coll = cfg.get("collection_name") or "mem0"
    if override:
        if "=" in override:
            pairs = dict(x.split("=", 1) for x in override.split(","))
            if coll in pairs:
                return pairs[coll]
        else:
            return override
    prov = provider.lower()
    if not re.fullmatch(r"[a-z0-9_]{1,32}", prov):
        prov = "other"
    host_hash = keyed_hash(
        purpose_key(root, "host", tenant), kid, normalize_host(_ref_endpoint(prov, cfg)).encode()
    )
    if not re.fullmatch(r"[\x21-\x7e]{1,128}", coll):
        coll = keyed_hash(purpose_key(root, "native", tenant), kid, coll.encode())
    return f"{prov}:{host_hash}:{coll}"


def gen_store_ref() -> dict:
    key_string = gen_keys()["hmac_key"]
    tenant, kid, root = parse_mvk1(key_string)
    cases = []
    for name, provider, cfg, override in STORE_REF_CASES:
        case = {"name": name, "provider": provider, "config": cfg}
        if override is not None:
            case["override"] = override
        case["endpoint"] = _ref_endpoint(
            provider.lower() if re.fullmatch(r"[a-z0-9_]{1,32}", provider.lower()) else "other", cfg
        )
        case["ref"] = ref_store_ref(provider, cfg, override, root, kid, tenant)
        cases.append(case)
    return {
        "description": "Design 5.5 store.ref (DECISIONS 2026-12-15): provider:host-hash(endpoint):collection, with the MEMVOY_STORE_REF override. 'endpoint' is the plain string that is hashed and never sent. Python SDK and connectors.",
        "hmac_key": key_string,
        "cases": cases,
        "invalid_overrides": STORE_REF_BAD_OVERRIDES,
    }


GROUPS = {
    "jcs": gen_jcs,
    "keys": gen_keys,
    "fingerprints": gen_fingerprints,
    "entry": gen_entry,
    "merkle": gen_merkle,
    "note": gen_note,
    "signatures": gen_signatures,
    "store_ref": gen_store_ref,
}


def render(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: vectorref.py --write")
    for name, fn in GROUPS.items():
        d = VECTORS / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "vectors.json").write_text(render(fn()), encoding="utf-8")
