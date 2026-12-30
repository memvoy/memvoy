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
import os
import pathlib
import posixpath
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
    emails = ["Dev.Person@Example.COM", "ÉLODIE.Straße@Exämple.org"]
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
        *(
            {
                "purpose": "native",
                "note": "git author email: whole address case-folded (Unicode 15.1.0 full folding)",
                "input": e,
                "normalized": casefold(e),
                "hash": keyed_hash(k["native"], 1, casefold(e).encode()),
            }
            for e in emails
        ),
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
    command = json.loads((ROOT / "testdata/schemas/command/valid-redact.json").read_text())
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
# Written from the README "Store ref" text, not from the SDK. None stands for "unparsed".
PROD = "{PROD}"  # placeholder for a computed ref used as an override value
PG = "pgvector"
QD = "qdrant"
GIT = "git"
MP = "mem0_platform"
CM = "claude_memory"
CM_PATH = "/home/ana/.claude/projects/-home-ana-src-app/memory"
M1, M2 = "5f0c1e2a9d7b4c55a39d0c9e1f2a3b4c", "0a1b2c3d4e5f60718293a4b5c6d7e8f9"  # install ids (random in use)
WIN_PATH = "C:\\Users\\Ana\\.claude\\projects\\C--src-app\\memory"
UNC_PATH = "\\\\fs01\\home\\ana\\.claude\\projects\\-src-app\\memory"


def pg(**cfg):
    return {"collection_name": "memories", **cfg}


def dsn(text):
    return pg(connection_string=text)


STORE_REF_CASES = [
    # name, provider, config, override
    ("pgvector-fields", PG, pg(host="DB.Example.com", port=5433, dbname="agents"), None),
    ("pgvector-defaults", PG, {"collection_name": "mem0"}, None),
    ("pgvector-url", PG, dsn("postgresql://u:CANARY-pw@db.example.com:5433/agents?sslmode=require"), None),
    ("pgvector-url-default-port", PG, dsn("postgres://db.example.com/agents"), None),
    (
        "pgvector-libpq",
        PG,
        dsn("host=db.example.com port=5433 dbname=agents user=u password=CANARY-pw"),
        None,
    ),
    ("pgvector-ipv6-field", PG, pg(host="::1", port=5432, dbname="agents"), None),
    ("pgvector-ipv6-url", PG, dsn("postgresql://u:CANARY@[2001:DB8::1]:5433/agents"), None),
    ("pgvector-ipv6-url-bad", PG, dsn("postgresql://[2001:db8::1]x/agents"), None),
    ("pgvector-pool", PG, pg(connection_pool="<pool object>"), None),
    ("pw-slash", PG, dsn("postgresql://u:CANARY/x@db.example.com:5432/agents"), None),
    ("pw-slash-digits", PG, dsn("postgresql://u:5432/CANARY@db.example.com/agents"), None),
    ("pw-hash", PG, dsn("postgresql://u:CANARY#x@db.example.com/agents"), None),
    ("pw-question", PG, dsn("postgresql://u:CANARY?x@db.example.com/agents"), None),
    ("pw-question-digits", PG, dsn("postgresql://u:5432?a=CANARY@db.example.com/agents"), None),
    ("pw-at", PG, dsn("postgresql://u:CAN@RY@db.example.com/agents"), None),
    ("url-port-out-of-range", PG, dsn("postgresql://db.example.com:70000/agents"), None),
    ("url-port-zero", PG, dsn("postgresql://db.example.com:0/agents"), None),
    ("url-port-leading-zero", PG, dsn("postgresql://db.example.com:05433/agents"), None),
    ("url-multi-host", PG, dsn("postgresql://a.example.com,b.example.com/agents"), None),
    ("url-query-host-port", PG, dsn("postgresql:///agents?host=DB.example.com&port=5433"), None),
    ("url-query-socket", PG, dsn("postgresql:///agents?host=%2Fvar%2Frun%2Fpostgresql"), None),
    ("url-query-item-without-eq", PG, dsn("postgresql://db.example.com/agents?sslmode"), None),
    ("url-query-multi-host", PG, dsn("postgresql:///agents?host=a.example.com,b.example.com"), None),
    ("url-dbname-pct-space", PG, dsn("postgresql://db.example.com/my%20db"), None),
    ("url-dbname-pct-letter", PG, dsn("postgresql://db.example.com/%64b"), None),
    ("url-dbname-plain-db", PG, dsn("postgresql://db.example.com/db"), None),
    ("url-bad-pct", PG, dsn("postgresql://db.example.com/a%zz"), None),
    ("url-bad-utf8-pct", PG, dsn("postgresql://db.example.com/a%ff"), None),
    ("url-dbname-default-user", PG, dsn("postgresql://Alice:CANARY@db.example.com"), None),
    ("url-dbname-default-query-user", PG, dsn("postgresql://db.example.com?user=bob"), None),
    ("url-dbname-expands", PG, dsn("postgresql://db.example.com?dbname=host%3Devil.example.com"), None),
    ("url-two-colons", PG, dsn("postgresql://db.example.com:5432:1/agents"), None),
    ("libpq-bad-port", PG, dsn("host=db.example.com port=x5432 dbname=agents"), None),
    ("libpq-quoted", PG, dsn("host=db.example.com password='CANARY host=evil' dbname=agents"), None),
    ("libpq-quoted-escape", PG, dsn(r"host=db.example.com password='CAN\'ARY' dbname='a\\b'"), None),
    ("libpq-spaces-around-eq", PG, dsn("host = db.example.com  port =5433\tdbname= agents"), None),
    ("libpq-unquoted-escape", PG, dsn(r"host=db.example.com dbname=my\ db"), None),
    ("libpq-unterminated-quote", PG, dsn("host=db.example.com password='CANARY"), None),
    ("libpq-trailing-backslash", PG, dsn("host=db.example.com password=CANARY\\"), None),
    (
        "libpq-unterminated-quote-after-space",
        PG,
        dsn("host=db.example.com dbname=agents password= 'CANARY=1"),
        None,
    ),
    ("libpq-empty-value-then-key", PG, dsn("host=db.example.com dbname= user=agents"), None),
    ("libpq-quote-then-key", PG, dsn("host='db.example.com'dbname=agents"), None),
    ("libpq-no-eq", PG, dsn("host=db.example.com CANARY"), None),
    ("libpq-dbname-default-user", PG, dsn("host=db.example.com user=Alice"), None),
    ("libpq-hostaddr", PG, dsn("hostaddr=192.0.2.7 dbname=agents"), None),
    ("libpq-multi-host", PG, dsn("host=a.example.com,b.example.com dbname=agents"), None),
    ("libpq-port-leading-zero", PG, dsn("host=db.example.com port=05433 dbname=agents"), None),
    ("libpq-socket-dir", PG, dsn("host=/Var/Run/PostgreSQL. dbname=agents"), None),
    ("fields-port-string", PG, pg(host="db.example.com", port="5433", dbname="agents"), None),
    ("fields-port-bool", PG, pg(host="db.example.com", port=True, dbname="agents"), None),
    ("fields-port-float", PG, pg(host="db.example.com", port=5433.0, dbname="agents"), None),
    ("fields-host-not-string", PG, pg(host=7, dbname="agents"), None),
    ("fields-dbname-default-user", PG, pg(host="db.example.com", user="Alice"), None),
    ("fields-host-trailing-dot", PG, pg(host="db.", port=5433, dbname="agents"), None),
    ("fields-host-no-dot", PG, pg(host="db", port=5433, dbname="agents"), None),
    ("fields-dbname-case-upper", PG, pg(host="db", dbname="Agents"), None),
    ("fields-dbname-case-lower", PG, pg(host="db", dbname="agents"), None),
    ("fields-host-only-dot", PG, pg(host=".", dbname="agents"), None),
    ("qdrant-url", QD, pg(url="https://Qdrant.Example.com:6334/api?x=1"), None),
    ("qdrant-url-default-port", QD, pg(url="http://qdrant"), None),
    ("qdrant-url-userinfo-slash", QD, pg(url="https://u:CANARY/x@q.example.com:6333"), None),
    ("qdrant-url-no-scheme-a", QD, pg(url="a.example.com:6333"), None),
    ("qdrant-url-no-scheme-b", QD, pg(url="b.example.com:6333"), None),
    ("qdrant-url-no-scheme-no-port", QD, pg(url="a.example.com"), None),
    ("qdrant-url-bad-scheme", QD, pg(url="1http://a.example.com"), None),
    ("qdrant-url-no-host", QD, pg(url="http://:6333"), None),
    ("qdrant-url-user-bad-utf8", QD, pg(url="http://%ff@q.example.com"), None),
    ("qdrant-url-user-bad-pct", QD, pg(url="http://u%zz:CANARY@q.example.com:6334"), None),
    ("qdrant-url-user-ok", QD, pg(url="http://u%41:CANARY%zz@q.example.com:6334"), None),
    ("qdrant-url-ipv6", QD, pg(url="http://[::1]:6334"), None),
    ("qdrant-host", QD, pg(host="qdrant", port=6333), None),
    ("qdrant-host-port-string", QD, pg(host="qdrant", port="06334"), None),
    ("qdrant-path", QD, {"path": "/tmp/qdrant", "collection_name": "mem0"}, None),
    ("qdrant-path-dotdot", QD, {"path": "/tmp/qdrant/../qdrant", "collection_name": "mem0"}, None),
    ("qdrant-path-slashes", QD, {"path": "/tmp//qdrant/./", "collection_name": "mem0"}, None),
    ("qdrant-default", QD, {"collection_name": "mem0"}, None),
    (
        "qdrant-client",
        QD,
        {"client": "<client object>", "path": "/tmp/qdrant", "collection_name": "mem0"},
        None,
    ),
    ("other-provider", "chroma", pg(host="chroma"), None),
    ("provider-not-a-token", "My Store!", pg(), None),
    ("provider-uppercase", "PGVector", pg(host="db"), None),
    ("collection-with-space", PG, {"host": "db", "collection_name": "CANARY team memories"}, None),
    ("collection-missing", PG, {"host": "db"}, None),
    ("override-single", PG, pg(host="localhost"), PROD),
    ("override-single-newline", PG, pg(host="localhost"), PROD + "\n"),
    ("override-by-collection", PG, pg(host="localhost"), "other={OTHER},memories=" + PROD),
    ("override-other-collection", PG, pg(host="localhost"), "other=" + PROD),
    # git repositories (memvoy-hook, git connector): config url = the origin remote
    # hosted Mem0 (Mem0 Platform): config host = MemoryClient base URL, collection = project_id
    ("mem0-platform-default-host", MP, {"project_id": "proj_A1"}, None),
    ("mem0-platform-https", MP, {"host": "https://api.mem0.ai", "project_id": "proj_A1"}, None),
    (
        "mem0-platform-explicit-port",
        MP,
        {"host": "HTTPS://API.Mem0.ai:443/v1/?CANARY=1", "project_id": "proj_A1"},
        None,
    ),
    ("mem0-platform-other-project", MP, {"host": "https://api.mem0.ai", "project_id": "proj_B2"}, None),
    ("mem0-platform-org-ignored", MP, {"org_id": "org_CANARY", "project_id": "proj_A1"}, None),
    ("mem0-platform-http", MP, {"host": "http://mem0-proxy.internal", "project_id": "proj_A1"}, None),
    ("mem0-platform-no-scheme", MP, {"host": "mem0-proxy.internal:8443", "project_id": "proj_A1"}, None),
    ("mem0-platform-userinfo", MP, {"host": "https://u:CANARY@api.mem0.ai", "project_id": "proj_A1"}, None),
    ("mem0-platform-bad-scheme", MP, {"host": "ftp://api.mem0.ai", "project_id": "proj_A1"}, None),
    ("mem0-platform-no-host", MP, {"host": "https://:443", "project_id": "proj_A1"}, None),
    ("mem0-platform-bad-port", MP, {"host": "https://api.mem0.ai:99999", "project_id": "proj_A1"}, None),
    ("mem0-platform-host-not-string", MP, {"host": 443, "project_id": "proj_A1"}, None),
    ("mem0-platform-no-project", MP, {"host": "https://api.mem0.ai"}, None),
    ("mem0-platform-empty-project", MP, {"host": "https://api.mem0.ai", "project_id": ""}, None),
    ("mem0-platform-project-not-string", MP, {"host": "https://api.mem0.ai", "project_id": 42}, None),
    ("mem0-platform-no-project-override", MP, {"host": "https://api.mem0.ai"}, PROD),
    ("mem0-platform-collection-name-ignored", MP, {"collection_name": "proj_A1"}, None),
    ("mem0-platform-override", MP, {"project_id": "proj_A1"}, "proj_A1=" + PROD),
    ("git-https-token-canary", GIT, {"url": "https://x-access-token:CANARY@github.com/o/r.git"}, None),
    ("git-https", GIT, {"url": "https://github.com/o/r"}, None),
    ("git-scp", GIT, {"url": "git@GitHub.com:o/r.git"}, None),
    ("git-ssh-default-port", GIT, {"url": "ssh://git@github.com:22/o/r.git/"}, None),
    ("git-ssh-port", GIT, {"url": "ssh://git@git.example.com:2222/o/r.git"}, None),
    ("git-https-port", GIT, {"url": "https://git.example.com:8443/group/sub/r.git"}, None),
    ("git-https-query-fragment", GIT, {"url": "HTTPS://github.com:443/o//r/?CANARY=1#x"}, None),
    ("git-scheme-git", GIT, {"url": "git://git.example.com/o/r.git"}, None),
    ("git-case-kept", GIT, {"url": "https://github.com/Org/Repo.git"}, None),
    ("git-pw-slash", GIT, {"url": "https://u:CANARY/x@github.com/o/r.git"}, None),
    ("git-scp-password", GIT, {"url": "u:CANARY@github.com:o/r.git"}, None),
    ("git-scp-ipv6", GIT, {"url": "[::1]:o/r.git"}, None),
    ("git-file-url", GIT, {"url": "file:///srv/git/r.git"}, None),
    ("git-file-url-host", GIT, {"url": "file://host/srv/git/r.git"}, None),
    ("git-local-path", GIT, {"url": "/srv/git/../git/r.git"}, None),
    ("git-relative-path", GIT, {"url": "../r.git"}, None),
    ("git-unknown-scheme", GIT, {"url": "ftp://git.example.com/o/r.git"}, None),
    ("git-no-repo", GIT, {"url": "https://github.com/"}, None),
    ("git-dot-git-only", GIT, {"url": "https://github.com/o/.git"}, None),
    ("git-dotdot", GIT, {"url": "https://github.com/o/../r"}, None),
    ("git-no-origin", GIT, {"url": None}, None),
    ("git-no-origin-install-id", GIT, {"url": None, "machine": M1, "path": "/home/ana/src/app/.git"}, None),
    ("git-no-origin-normalized", GIT, {"machine": M1, "path": "/home/ana/src/./app/x/../.git/"}, None),
    (
        "git-no-origin-other-machine",
        GIT,
        {"url": None, "machine": M2, "path": "/home/ana/src/app/.git"},
        None,
    ),
    (
        "git-no-origin-windows",
        GIT,
        {"url": None, "machine": M1, "path": "C:\\Users\\Ana\\src\\app\\.git"},
        None,
    ),
    (
        "git-no-origin-bad-install-id",
        GIT,
        {"url": None, "machine": "dev-laptop", "path": "/home/ana/src/app/.git"},
        None,
    ),
    ("git-no-origin-relative-path", GIT, {"url": None, "machine": M1, "path": ".git"}, None),
    (
        "git-origin-wins-over-install-id",
        GIT,
        {"url": "https://github.com/o/r", "machine": M1, "path": "/x/.git"},
        None,
    ),
    (
        "git-unparsed-origin-install-id",
        GIT,
        {"url": "file://nas/git/r.git", "machine": M1, "path": "/home/ana/src/app/.git"},
        None,
    ),
    (
        "git-relative-origin-install-id",
        GIT,
        {"url": "../r.git", "machine": M1, "path": "/home/ana/src/app/.git"},
        None,
    ),
    ("git-unparsed-origin-no-install-id", GIT, {"url": "file://nas/git/r.git"}, None),
    ("git-explicit-collection", GIT, {"url": "https://github.com/o/r", "collection_name": "files"}, None),
    ("git-windows-drive-backslash", GIT, {"url": "C:\\repo"}, None),
    ("git-windows-drive-slash", GIT, {"url": "C:/repo"}, None),
    ("git-windows-drive-normalized", GIT, {"url": "c:/Users/Ana/src/x/../repo/"}, None),
    ("git-windows-extended-prefix", GIT, {"url": "\\\\?\\C:\\Users\\Ana\\src\\repo"}, None),
    ("git-windows-unc", GIT, {"url": "\\\\fs01\\git\\repo.git"}, None),
    ("git-file-url-windows-drive", GIT, {"url": "file:///C:/Users/Ana/src/repo"}, None),
    ("git-local-double-slash-kept", GIT, {"url": "//srv/git/r.git"}, None),
    ("git-local-triple-slash-collapses", GIT, {"url": "///srv/git/r.git"}, None),
    ("git-scp-one-letter-host", GIT, {"url": "c:o/r.git"}, None),
    ("claude-memory", CM, {"machine": M1, "path": CM_PATH}, None),
    (
        "claude-memory-normalized",
        CM,
        {"machine": M1, "path": "/home/ana//.claude/./projects/x/../-home-ana-src-app/memory/"},
        None,
    ),
    ("claude-memory-other-machine", CM, {"machine": M2, "path": CM_PATH}, None),
    (
        "claude-memory-double-slash-kept",
        CM,
        {"machine": M1, "path": "//srv/home/ana/.claude/projects/-a/memory"},
        None,
    ),
    (
        "claude-memory-triple-slash-collapses",
        CM,
        {"machine": M1, "path": "///srv/home/ana/.claude/projects/-a/memory"},
        None,
    ),
    ("claude-memory-windows-drive", CM, {"machine": M1, "path": WIN_PATH}, None),
    (
        "claude-memory-windows-drive-normalized",
        CM,
        {"machine": M1, "path": "c:/Users/Ana/.claude/projects/x/../C--src-app/memory/"},
        None,
    ),
    ("claude-memory-windows-extended-prefix", CM, {"machine": M1, "path": "\\\\?\\" + WIN_PATH}, None),
    ("claude-memory-windows-unc", CM, {"machine": M1, "path": UNC_PATH}, None),
    (
        "claude-memory-windows-unc-extended-prefix",
        CM,
        {"machine": M1, "path": "\\\\?\\UNC\\" + UNC_PATH[2:]},
        None,
    ),
    ("claude-memory-windows-device-path", CM, {"machine": M1, "path": "\\\\.\\pipe\\memory"}, None),
    ("claude-memory-windows-drive-relative", CM, {"machine": M1, "path": "C:memory"}, None),
    ("claude-memory-relative-path", CM, {"machine": M1, "path": "memory"}, None),
    ("claude-memory-no-machine", CM, {"path": CM_PATH}, None),
    ("claude-memory-hostname-not-an-id", CM, {"machine": "dev-laptop", "path": CM_PATH}, None),
    ("claude-memory-upper-case-id", CM, {"machine": M1.upper(), "path": CM_PATH}, None),
    ("claude-memory-collection-ignored", CM, {"machine": M1, "path": CM_PATH, "collection_name": "x"}, None),
]
STORE_REF_BAD_OVERRIDES = [
    "",
    "has space",
    "prod-db.example.com",
    "pgvector:prod-db:memories",
    "memories=pgvector:prod-db:memories",
    PROD + "\n\n",
    PROD + "\r\n",
    PROD + " ",
    " " + PROD,
    "\t" + PROD,
    "a=" + PROD + ", b=" + PROD,
    "a = " + PROD,
    "a=b, c=d",
    "a=" + PROD + ",a=" + PROD,
    "=" + PROD,
    "a=",
    PROD + "," + PROD,
    "a=" + PROD + ",",
    "{UPPER}",
    "{K0}",
    "{K_LEADING_ZERO}",
    "{NONCANONICAL}",
    "{SHORT}",
    "{PADDED}",
    "{THREE_PARTS}",
]

_SP = " \t\n\v\f\r"
_HOSTPORT = re.compile(
    r"\[(?P<v6>[0-9A-Fa-f:.]+)\](?::(?P<p6>.*))?|(?P<h>(?!\[)[^:]*)(?::(?P<p>[^:]*))?", re.S
)
_LIBPQ_ITEM = re.compile(
    rf"[{_SP}]*(?P<k>[^={_SP}]+)[{_SP}]*=[{_SP}]*(?P<v>'(?:[^'\\]|\\.)*'|(?![{_SP}'])(?:[^{_SP}\\]|\\.)*)",
    re.S,
)


def _pct(text):
    """Strict percent-decoding, None when malformed."""
    if not re.fullmatch(r"(?:[^%]|%[0-9A-Fa-f]{2})*", text, re.S):
        return None
    try:
        return urllib.parse.unquote_to_bytes(text).decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return None


def _canon_port(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        v = str(v)
    if not isinstance(v, str):
        return None
    m = re.fullmatch(r"0*([1-9][0-9]{0,4})", v)
    return m.group(1) if m and int(m.group(1)) <= 65535 else None


def _endpoint_host(h):
    if "," in h:
        return None
    if h[:1] == "/":
        return h
    if h[-1:] == ".":
        h = h[:-1]
    h = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in h)
    if h == "":
        return None
    return "[" + h + "]" if ":" in h else h


def _split_authority(rest):
    """(user or None, host or None, port text or None) or None."""
    m = re.match(r"[^/?#]*", rest)
    auth, after = m.group(0), rest[m.end() :]
    if "@" in after:
        return None
    user = None
    if "@" in auth:
        info, auth = auth.rsplit("@", 1)
        user = _pct(info.split(":", 1)[0])
        if user is None:
            return None
    hp = _HOSTPORT.fullmatch(auth)
    if hp is None:
        return None
    if hp.group("v6") is not None:
        host, port = hp.group("v6"), hp.group("p6")
    else:
        host, port = _pct(hp.group("h")), hp.group("p")
        if host is None:
            return None
    return user, host, port, after


def _absent(v):
    return v is None or v == ""


def _ref_pg(cfg):
    conn = cfg.get("connection_string")
    vals = {}
    if not _absent(conn):
        if not isinstance(conn, str):
            return None
        if conn.startswith("postgresql://") or conn.startswith("postgres://"):
            if "#" in conn:
                return None
            parts = _split_authority(conn.split("://", 1)[1])
            if parts is None:
                return None
            user, host, port, after = parts
            vals.update(user=user, host=host, port=port)
            path, _, query = after.partition("?")
            if path[1:]:
                vals["dbname"] = _pct(path[1:])
                if vals["dbname"] is None:
                    return None
            for item in query.split("&") if query else []:
                if "=" not in item:
                    return None
                k, v = (_pct(x) for x in item.split("=", 1))
                if k is None or v is None:
                    return None
                if k in ("host", "port", "dbname", "user"):
                    vals[k] = v
        else:
            pos = 0
            while conn[pos:].strip(_SP):
                m = _LIBPQ_ITEM.match(conn, pos)
                if m is None:
                    return None
                v = m.group("v")
                if v.startswith("'"):
                    v = v[1:-1]
                vals[m.group("k")] = re.sub(r"\\(.)", r"\1", v, flags=re.S)
                pos = m.end()
            if _absent(vals.get("host")):
                vals["host"] = vals.get("hostaddr")
        db = vals.get("dbname")
        if not _absent(db) and ("=" in db or db.startswith(("postgresql://", "postgres://"))):
            return None
    elif cfg.get("connection_pool") is not None:
        return "default"
    else:
        for k in ("host", "dbname", "user"):
            if not _absent(cfg.get(k)) and not isinstance(cfg.get(k), str):
                return None
        vals = {k: cfg.get(k) for k in ("host", "port", "dbname", "user")}
    port = "5432" if _absent(vals.get("port")) else _canon_port(vals["port"])
    host = _endpoint_host("localhost" if _absent(vals.get("host")) else vals["host"])
    if port is None or host is None:
        return None
    db = next((x for x in (vals.get("dbname"), vals.get("user")) if not _absent(x)), "postgres")
    return f"{host}:{port}/{db}"


def _posix_abspath(p):
    if not p.startswith("/"):
        p = os.getcwd() + "/" + p
    lead = "//" if p.startswith("//") and not p.startswith("///") else "/"
    out = []
    for seg in p.split("/"):
        if seg == "..":
            out = out[:-1]
        elif seg not in ("", "."):
            out.append(seg)
    return lead + "/".join(out)


def _ref_qdrant(cfg):
    if cfg.get("client") is not None:
        return "default"
    url, host, path = cfg.get("url"), cfg.get("host"), cfg.get("path")
    if not _absent(url):
        if not isinstance(url, str):
            return None
        if "://" in url:
            m = re.fullmatch(r"[A-Za-z][A-Za-z0-9+.\-]*://(.*)", url, re.S)
            if m is None:
                return None
            url = m.group(1)
        parts = _split_authority(url)
        if parts is None or not parts[1]:
            return None
        h, p = _endpoint_host(parts[1]), "6333" if _absent(parts[2]) else _canon_port(parts[2])
        return None if h is None or p is None else f"{h}:{p}"
    if not _absent(host):
        if not isinstance(host, str):
            return None
        h = _endpoint_host(host)
        p = "6333" if _absent(cfg.get("port")) else _canon_port(cfg.get("port"))
        return None if h is None or p is None else f"{h}:{p}"
    if not _absent(path):
        return "path:" + _posix_abspath(path) if isinstance(path, str) else None
    return "default"


_GIT_PORTS = {"https": "443", "http": "80", "ssh": "22", "git+ssh": "22", "ssh+git": "22", "git": "9418"}


def _git_repo_path(p):
    segs = [x for x in p.split("/") if x != ""]
    if segs and segs[-1].endswith(".git"):
        segs[-1] = segs[-1][: -len(".git")]
    if not segs or any(x in ("", ".", "..") for x in segs):
        return None
    return "/".join(segs)


def _ref_git_install(cfg):
    """No origin, or one outside the forms: the hook's install id and the common git dir, else None."""
    machine, path = cfg.get("machine"), cfg.get("path")
    if not isinstance(machine, str) or not re.fullmatch(r"[0-9a-f]{32}", machine):
        return None
    if not isinstance(path, str) or not _is_unicode(path):
        return None
    local = _ref_local(path)
    return None if local is None else machine + ":path:" + local


def _ref_git(cfg):
    url = cfg.get("url")
    if _absent(url):
        return None
    if not isinstance(url, str):
        return None
    if "://" in url:
        scheme, rest = url.split("://", 1)
        scheme = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in scheme)
        if scheme == "file":
            if rest[:1] != "/":
                return None
            decoded = _pct(rest)
            if decoded is not None and re.match(r"/[A-Za-z]:[\\/]", decoded):  # file:///C:/repo
                decoded = decoded[1:]
            local = None if decoded is None else _ref_local(decoded)
            return None if local is None else "path:" + local
        if scheme not in _GIT_PORTS:
            return None
        parts = _split_authority(rest)
        if parts is None or not parts[1]:
            return None
        _, host, port, after = parts
        h = _endpoint_host(host)
        p = _GIT_PORTS[scheme] if _absent(port) else _canon_port(port)
        repo = _git_repo_path(re.match(r"[^?#]*", after).group(0))
        if h is None or p is None or repo is None:
            return None
        return (h if p == _GIT_PORTS[scheme] else f"{h}:{p}") + "/" + repo
    if url.startswith("/") or url.startswith(BS * 2) or re.match(r"[A-Za-z]:[/\\]", url):
        local = _ref_local(url)
        return None if local is None else "path:" + local
    if ":" not in url:
        return None
    before, after = url.split(":", 1)
    host = before.split("@")[-1]
    if "/" in before or before.startswith("[") or host == "" or "@" in after:
        return None
    h, repo = _endpoint_host(host), _git_repo_path(after)
    return None if h is None or repo is None else f"{h}/{repo}"


_HTTP_PORTS = {"https": "443", "http": "80"}


def _ref_mem0_platform(cfg):
    if _absent(cfg.get("project_id")) or not isinstance(cfg.get("project_id"), str):
        return None  # fail closed: no default project
    url = cfg.get("host")
    if _absent(url):
        url = "https://api.mem0.ai"
    if not isinstance(url, str):
        return None
    default = "443"
    if "://" in url:
        scheme, url = url.split("://", 1)
        default = _HTTP_PORTS.get("".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in scheme))
        if default is None:
            return None
    parts = _split_authority(url)
    if parts is None or not parts[1]:
        return None
    h, p = _endpoint_host(parts[1]), default if _absent(parts[2]) else _canon_port(parts[2])
    return None if h is None or p is None else f"{h}:{p}"


BS = "\\"


def _win_norm(root, rest):
    """Windows path normalization written out: backslash or slash separators, "." and empty parts
    dropped, ".." pops (never above the root), joined with backslashes after the root."""
    parts = []
    for seg in re.split(r"[\\/]", rest):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return root + BS.join(parts)


def _ref_local(path):
    """A local path, normalized the same on every platform: a "/" path POSIX normalized (a leading
    "//" kept, three or more collapse to one), a drive or UNC path Windows normalized with the drive
    letter lowercased (an extended-length prefix dropped); None for anything else."""
    if path.startswith("/"):
        return posixpath.normpath(path)
    if path.startswith(BS * 2 + "?" + BS + "UNC" + BS):
        path = BS * 2 + path[8:]
    elif re.match(r"\\\\\?\\[A-Za-z]:[\\/]", path):
        path = path[4:]
    if re.match(r"[A-Za-z]:[\\/]", path):
        return _win_norm(path[0].lower() + ":" + BS, path[3:])
    m = re.match(r"[\\/]{2}([^\\/?.][^\\/]*)[\\/]+([^\\/]+)(.*)", path, re.S)
    if m:
        return _win_norm(BS * 2 + m.group(1) + BS + m.group(2) + BS, m.group(3))
    return None


def _ref_claude_memory(cfg):
    """<machine>:path:<dir>: the install id (32 lowercase hex) and the directory (`_ref_local`)."""
    machine, path = cfg.get("machine"), cfg.get("path")
    if not isinstance(machine, str) or not re.fullmatch(r"[0-9a-f]{32}", machine):
        return None
    local = _ref_local(path) if isinstance(path, str) else None
    return None if local is None else machine + ":path:" + local


def ref_provider(provider):
    p = provider.lower()
    return p if re.fullmatch(r"[a-z0-9_]{1,32}", p) else "other"


def ref_endpoint(provider, cfg):
    fn = {
        "pgvector": _ref_pg,
        "qdrant": _ref_qdrant,
        "git": _ref_git,
        MP: _ref_mem0_platform,
        CM: _ref_claude_memory,
    }.get(ref_provider(provider))
    if fn is None:
        return "default"
    ep = None
    keys = [k for k in _REF_TEXT_KEYS if not (fn is _ref_git and k == "path")]  # the fallback checks it
    if all(not isinstance(cfg.get(k), str) or _is_unicode(cfg[k]) for k in keys):
        ep = fn(cfg)
    if ep is None and fn is _ref_git:
        ep = _ref_git_install(cfg)
    return "unparsed" if ep is None else ep


_REF_TEXT_KEYS = ("connection_string", "url", "host", "port", "dbname", "user", "path")


def _is_unicode(s):
    return not re.search("[\ud800-\udfff]", s)


_REF_SHAPE = r"[a-z0-9_]{1,32}(?::k[1-9][0-9]{0,3}:[A-Za-z0-9_\-]{42}[AEIMQUYcgkosw048]){2}"


def ref_override(text, coll):
    """The forced ref for `coll`, None if the override does not cover it; raises on a bad override."""
    if text.endswith("\n"):
        text = text[:-1]
    if re.fullmatch(_REF_SHAPE, text):
        return text
    pairs = {}
    for item in text.split(","):
        m = re.fullmatch(r"([\x21-\x2b\x2d-\x3c\x3e-\x7e]{1,128})=(" + _REF_SHAPE + ")", item)
        if m is None or m.group(1) in pairs:
            raise ValueError("bad override")
        pairs[m.group(1)] = m.group(2)
    return pairs.get(coll)


def ref_store_ref(provider, cfg, override, root, kid, tenant):
    coll = cfg.get("project_id" if ref_provider(provider) == MP else "collection_name")
    if ref_provider(provider) == CM:
        coll = "memory"  # always: the directory is the store
    elif _absent(coll) or not isinstance(coll, str):
        coll = {"git": "files", MP: "unparsed"}.get(ref_provider(provider), "mem0")
    elif not _is_unicode(coll):
        coll = "unparsed"
    if override is not None:
        forced = ref_override(override, coll)
        if forced is not None:
            return forced
    ep = ref_endpoint(provider, cfg)
    host_hash = keyed_hash(purpose_key(root, "host", tenant), kid, ep.encode("utf-8"))
    coll_hash = keyed_hash(purpose_key(root, "native", tenant), kid, coll.encode("utf-8"))
    return f"{ref_provider(provider)}:{host_hash}:{coll_hash}"


def gen_store_ref() -> dict:
    key_string = gen_keys()["hmac_key"]
    tenant, kid, root = parse_mvk1(key_string)

    def computed(cfg):
        return ref_store_ref("pgvector", cfg, None, root, kid, tenant)

    prod = computed({"host": "prod-db.example.com", "collection_name": "memories"})
    head, h1, h2 = prod.rsplit(":", 4)[0], prod.split(":")[2], prod.split(":")[4]
    fill = {
        "{PROD}": prod,
        "{OTHER}": computed({"host": "prod-db.example.com", "collection_name": "other"}),
        "{UPPER}": "PG" + prod[2:],
        "{K0}": prod.replace(":k1:", ":k0:", 1),
        "{K_LEADING_ZERO}": prod.replace(":k1:", ":k01:", 1),
        "{NONCANONICAL}": prod[:-1] + ("B" if prod[-1] != "B" else "C"),
        "{SHORT}": prod[:-1],
        "{PADDED}": prod + "=",
        "{THREE_PARTS}": f"{head}:k1:{h1}",
    }
    assert re.fullmatch(_REF_SHAPE, prod) and h2

    def sub(text):
        for k, v in fill.items():
            text = text.replace(k, v)
        return text

    cases = []
    for name, provider, cfg, override in STORE_REF_CASES:
        case = {"name": name, "provider": provider, "config": cfg}
        if override is not None:
            case["override"] = override = sub(override)
        else:
            case["endpoint"] = ref_endpoint(provider, cfg)
        case["ref"] = ref_store_ref(provider, cfg, override, root, kid, tenant)
        cases.append(case)
    bad = [sub(x) for x in STORE_REF_BAD_OVERRIDES]
    for x in bad:
        try:
            ref_override(x, "a")
        except ValueError:
            continue
        raise AssertionError("override accepted: " + repr(x))
    return {
        "description": "Design 5.5 store.ref (DECISIONS 2026-12-15): provider:host-hash(endpoint):native-hash(collection), with the MEMVOY_STORE_REF override. 'endpoint' is the plain string that is hashed and never sent ('unparsed' when the address is outside the documented subset). Python SDK and connectors.",
        "hmac_key": key_string,
        "cases": cases,
        "invalid_overrides": bad,
    }


# --- sections (README "Sections"), written from the README text, not from memvoy.git ---------------


def ref_slug(heading):
    keep = []
    for c in heading:
        if "A" <= c <= "Z":
            c = c.lower()
        if c == " ":
            keep.append("-")
        elif c in ("-", "_") or unicodedata2.category(c)[:1] in ("L", "M", "N"):
            keep.append(c)
    return "".join(keep)


def ref_heading(line):
    m = re.fullmatch(r" {0,3}(#{1,6})([ \t].*)?", line, re.S)
    if m is None:
        return None
    t = (m.group(2) or "").strip(" \t")
    t = re.sub(r"(^|[ \t])#+\Z", "", t).rstrip(" \t")
    return len(m.group(1)), t


def ref_sections(path, data):
    """[(native_id, level, text)], or None when the bytes are not UTF-8."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text[:1] == "\ufeff":
        text = text[1:]
    lines = text.replace("\r\n", "\n").split("\n")
    heads = []
    fence = None
    for i, line in enumerate(lines):
        if fence:
            if re.fullmatch(r" {0,3}" + re.escape(fence[0]) + "{" + str(fence[1]) + r",}[ \t]*", line, re.S):
                fence = None
            continue
        m = re.fullmatch(r" {0,3}(```+|~~~+)(.*)", line, re.S)
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence = (m.group(1)[0], len(m.group(1)))
            continue
        h = ref_heading(line)
        if h:
            heads.append((i,) + h)

    def body(a, b):
        return "\n".join(lines[a:b]).rstrip(" \t\n")

    out = []
    first = heads[0][0] if heads else len(lines)
    if body(0, first) != "":
        out.append((path + "#", 0, body(0, first)))
    taken, last = {""}, {}
    for k, (i, level, title) in enumerate(heads):
        base = ref_slug(title)
        name = base
        while name in taken:
            last[base] = last.get(base, 0) + 1
            name = base + "-" + str(last[base])
        taken.add(name)
        nxt = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
        out.append((path + "#" + name, level, body(i, nxt)))
    return out


SECTION_CASES = [
    # name, path, text
    ("basic", "CLAUDE.md", "Project notes.\n\n# Build\nRun make.\n\n## Tests\nRun pytest.\n"),
    ("crlf", "CLAUDE.md", "Project notes.\r\n\r\n# Build\r\nRun make.\r\n\r\n## Tests\r\nRun pytest.\r\n"),
    ("bom", "CLAUDE.md", "\ufeffProject notes.\n\n# Build\nRun make.\n\n## Tests\nRun pytest.\n"),
    ("lone-cr", "CLAUDE.md", "# A\rB\nx\r\n"),
    ("nested-path", "docs/team/AGENTS.md", "# Style\nUse ruff.\n"),
    ("no-preamble", "MEMORY.md", "# One\n# Two\n"),
    ("blank-preamble", "MEMORY.md", "\n \t\n\n# One\nbody\n"),
    ("empty-file", "MEMORY.md", ""),
    ("preamble-only", "MEMORY.md", "just text\n\n"),
    ("trailing-whitespace", "MEMORY.md", "# A  \t\nline \n\n  \t\n\n# B"),
    ("fence-backtick", "CLAUDE.md", "# A\n```sh\n# not a heading\n```\n# B\n"),
    ("fence-tilde", "CLAUDE.md", "# A\n~~~\n# not\n~~~~ \n# B\n"),
    ("fence-longer-close", "CLAUDE.md", "# A\n````\n```\n# not\n````\n# B\n"),
    ("fence-other-char", "CLAUDE.md", "# A\n```\n~~~\n# not\n```\n# B\n"),
    ("fence-close-with-text", "CLAUDE.md", "# A\n```\n``` x\n# not\n```\n# B\n"),
    ("fence-unclosed", "CLAUDE.md", "# A\n```\n# not\n# still not\n"),
    ("fence-indented", "CLAUDE.md", "# A\n   ```\n# not\n   ```\n    ```\n# B\n"),
    ("not-fence-backtick-info", "CLAUDE.md", "# A\n``` a`b\n# B\n"),
    ("not-fence-two", "CLAUDE.md", "# A\n``\n# B\n"),
    ("indent", "CLAUDE.md", "   # Three\n    # Four\n\t# Tab\n"),
    ("not-headings", "CLAUDE.md", "#5 not\n####### seven\n> # quote\n- # item\nTitle\n=====\n#\tTab ok\n"),
    ("levels", "CLAUDE.md", "# 1\n## 2\n### 3\n#### 4\n##### 5\n###### 6\n"),
    ("closing-sequence", "CLAUDE.md", "# A #\n## B##\n### C # ##\n#### ###\n# D \\#\n# #E#\n"),
    ("empty-headings", "CLAUDE.md", "#\n# \n## !!!\n"),
    ("repeats", "CLAUDE.md", "# A\n# A\n# A-1\n# a\n# A 1\n"),
    ("punctuation", "CLAUDE.md", "# Hello, World! (v2.0) `code` _under_ a-b [link](http://x.y/z)\n"),
    ("spaces", "CLAUDE.md", "#   Two  spaces\t\n"),
    (
        "unicode",
        "CLAUDE.md",
        "# \u00dcber Caf\u00e9 \u65e5\u672c\u8a9e \u2014 rocket \U0001f680 \u0661\u0662 e\u0301\n",
    ),
    ("nfc-vs-nfd", "CLAUDE.md", "# Caf\u00e9\n# Cafe\u0301\n"),
]
SECTION_REJECT = [b"# A\n\xff\xfe\n", b"\xed\xa0\x80"]  # not UTF-8; a UTF-8-encoded surrogate


def gen_sections() -> dict:
    key_string = gen_keys()["hmac_key"]
    tenant, kid, root = parse_mvk1(key_string)
    content_key, native_key = purpose_key(root, "content", tenant), purpose_key(root, "native", tenant)
    cases = []
    for name, path, text in SECTION_CASES:
        secs = ref_sections(path, text.encode("utf-8"))
        cases.append(
            {
                "name": name,
                "path": path,
                "text": text,
                "sections": [
                    {
                        "native_id": nid,
                        "level": level,
                        "text": body,
                        "content_hash": keyed_hash(content_key, kid, body.encode("utf-8")),
                        "native_hash": keyed_hash(native_key, kid, nid.encode("utf-8")),
                    }
                    for nid, level, body in secs
                ],
            }
        )
    for raw in SECTION_REJECT:
        assert ref_sections("CLAUDE.md", raw) is None
    return {
        "description": "Design 9.3 file/git memory: Markdown memory files split into sections (native id path#slug), with content and native keyed hashes. memvoy-hook and the git connector must both reproduce these (DECISIONS 2026-12-15).",
        "hmac_key": key_string,
        "unicode_version": "15.1.0",
        "cases": cases,
        "must_reject_b64": [b64(x) for x in SECTION_REJECT],
    }


def plan_hash(entries: list[dict]) -> tuple[bytes, str]:
    """plan.create chunks -> (JCS of P, plan_hash): the rule in the plan.create schema's $comment."""
    chunks = sorted(entries, key=lambda e: e["chunk"]["i"])
    first = chunks[0]
    items = sorted((it for e in chunks for it in e["items"]), key=lambda it: it["n"])
    p = {
        "plan_kind": first["plan_kind"],
        "expires_at": first["expires_at"],
        "items": items,
        "counts": first.get("counts", {}),
        "refused": [r for e in chunks for r in e.get("refused", [])],
        "derived": [d for e in chunks for d in e.get("derived", [])],
    }
    for k in ("subject_hashes", "notices"):
        if k in first:
            p[k] = first[k]
    body = jcs(p)
    return body, sha256(b"memvoy-plan-v1\n" + body).hex()


def gen_plan_hash() -> dict:
    fixtures = ROOT / "testdata/schemas/ledger/plan.create"
    one = json.loads((fixtures / "valid-rollback-to-time.json").read_text())
    noticed = json.loads((fixtures / "valid-erasure-with-notices.json").read_text())
    everyone = json.loads((fixtures / "valid-erasure-without-user.json").read_text())
    first = json.loads((fixtures / "valid-erasure.json").read_text())
    first.update(
        chunk={"i": 1, "of": 2}, refused=[{"memory": "01JF5M4A1B2C3D4E5F6G7H8J9K", "reason": "erased"}]
    )
    second = dict(
        first,
        chunk={"i": 2, "of": 2},
        items=[dict(first["items"][0], n=4, memory="01JF5M7A1B2C3D4E5F6G7H8J9K")],
    )
    second.pop("counts")
    second.pop("subject_hashes")
    second.update(
        refused=[{"memory": "01JF5M8A1B2C3D4E5F6G7H8J9K", "reason": "stub"}],
        derived=[{"memory": "01JF5M7A1B2C3D4E5F6G7H8J9K", "confidence": "exact"}],
    )
    head = dict(one, chunk={"i": 1, "of": 2})
    head.pop("refused")
    tail = dict(one, chunk={"i": 2, "of": 2}, items=[])
    tail.pop("derived")
    cases = []
    for name, entries in (
        ("one chunk, rollback to a time", [one]),
        ("two chunks, erasure, ledgered out of order", [second, first]),
        ("two chunks, the second only refused (items [])", [head, tail]),
        ("one chunk, erasure with notices", [noticed]),
        ("one chunk, erasure of an agent for every user (subject_without_user)", [everyone]),
    ):
        body, h = plan_hash(entries)
        for e in entries:
            e["plan_hash"] = h
        cases.append({"name": name, "entries": entries, "jcs": body.decode(), "plan_hash": h})
    bare = dict(one)
    for k in ("refused", "derived"):
        bare.pop(k)
    _, h_bare = plan_hash([bare])
    _, h_empty = plan_hash([dict(bare, refused=[], derived=[])])
    assert h_bare == h_empty  # absent lists hash as [], whichever way the entry spells them
    return {
        "description": "plan_hash (plan.create $comment): lowercase hex SHA-256 of 'memvoy-plan-v1\\n' || JCS(P), P = {plan_kind, expires_at, items of every chunk in n order, counts of chunk 1 or {}, refused and derived of every chunk in chunk order or [], plus subject_hashes and notices of chunk 1 only when present}. Entries are plan.create payloads as ledgered, possibly out of chunk order; each carries the plan_hash.",
        "cases": cases,
    }


# --- PP7 redact.residual (ledger/redact.residual.json $comment) -------------------------

RESIDUAL_READ_KEYS = (
    "ts",
    "agent",
    "agent_source",
    "run",
    "read_id",
    "store",
    "op",
    "reader",
    "top_k",
    "reranked",
)
RESIDUAL_RESULT_KEYS = ("native_id", "content_hash", "rank", "score", "score_details", "blocked")
RESIDUAL_WRITE_KEYS = ("ts", "agent", "agent_source", "run", "store", "op", "status", "model")
RESIDUAL_OUTPUT_KEYS = ("native_id", "event", "content_hash", "fps", "attr", "native_version_ref", "labels")


def residual(entry: dict, command_id: str, erased: list[str]) -> bytes | None:
    """R(E, C, X): the redact.residual of entry E under redact command C with erased refs X, or None."""
    x = set(erased)
    p = entry["payload"]
    if entry["kind"] == "redact.residual":
        of = p["of"]
        body = p["read"] if of["kind"] == "memory.read" else p["write"]
        replaces = {"seq": entry["seq"], "payload_hash": entry["payload_hash"]}
    else:
        of = {"seq": entry["seq"], "kind": entry["kind"], "payload_hash": entry["payload_hash"]}
        body, replaces = p, None
    read = of["kind"] == "memory.read"
    if not read and body.get("status") != "ok":
        return None
    keys, list_key, item_keys = (
        (RESIDUAL_READ_KEYS, "results", RESIDUAL_RESULT_KEYS)
        if read
        else (RESIDUAL_WRITE_KEYS, "outputs", RESIDUAL_OUTPUT_KEYS)
    )
    out = {k: body[k] for k in keys if k in body}
    if "scope" in body and not x & set(body["scope"].values()):
        out["scope"] = body["scope"]
    if "run" in out and out["run"]["ref"] in x:
        del out["run"]
    items = [
        {k: it[k] for k in item_keys if k in it} for it in body.get(list_key, []) if it["native_id"] not in x
    ]
    if not items:
        return None
    out[list_key] = items
    res = {"kind": "redact.residual", "of": of, "command_id": command_id, "read" if read else "write": out}
    if replaces:
        res["replaces"] = replaces
    raw = jcs(res)
    assert not any(r.encode() in raw for r in x), "residual leaks an erased ref"
    return raw


def gen_residual() -> dict:
    store = {"kind": "mem0", "ref": "pgvector:k1:qKb4Gg-mMsuqtSrwZ0mIo_ZVHsNgkz8BdHa3irkDCPw:memories"}
    kh = ["k1:yg3yyVqhRMHQ_y_zyPln_cHenvDEEgs3JkFnAbUZ1hk", "k1:qKb4Gg-mMsuqtSrwZ0mIo_ZVHsNgkz8BdHa3irkDCPw"]
    alice, bob, agent = (
        "01JF5NA0A1B2C3D4E5F6G7H8J9",
        "01JF5NB0A1B2C3D4E5F6G7H8J9",
        "01JF5NC0A1B2C3D4E5F6G7H8J9",
    )
    rec_a, rec_a2, rec_b, rec_c = (
        "01JF5RA0A1B2C3D4E5F6G7H8J9",
        "01JF5RA1A1B2C3D4E5F6G7H8J9",
        "01JF5RB0A1B2C3D4E5F6G7H8J9",
        "01JF5RC0A1B2C3D4E5F6G7H8J9",
    )
    run_a, run_x = "01JF5NR0A1B2C3D4E5F6G7H8J9", "01JF5NR1A1B2C3D4E5F6G7H8J9"
    mem_a, ver_a = "01JF5M0A1B2C3D4E5F6G7H8J9K", "01JF5V0A1B2C3D4E5F6G7H8J9K"
    cmd1, cmd2 = "01JF6C0A1B2C3D4E5F6G7H8J9K", "01JF6C1A1B2C3D4E5F6G7H8J9K"
    blocked = {"rule_id": "owner", "mode": "detect", "cause": "rule"}
    x_alice = [rec_a, rec_a2, mem_a, ver_a, alice, run_a]  # her records, memory, version, user id and run id
    read = {
        "seq": 41,
        "kind": "memory.read",
        "read_id": "01JF5RD0A1B2C3D4E5F6G7H8J9",
        "ts": "2026-12-12T16:40:02.01833Z",
        "agent": "coding",
        "agent_source": "token",
        "op_id": "01JF5P0A1B2C3D4E5F6G7H8J9K",
        "run": {"ref": run_x, "link_source": "explicit"},
        "store": store,
        "op": "search",
        "scope": {"user_id": bob, "agent_id": agent},
        "query_hash": kh[1],
        "filters_hash": kh[0],
        "top_k": 5,
        "reranked": True,
        "reader": "agent",
        "page": {"index": 0, "count": 2},
        "total_results": 6,
        "results": [
            {
                "native_id": rec_b,
                "content_hash": kh[0],
                "rank": 1,
                "score": 0.83,
                "score_details": {"vector": 0.79, "rerank": 0.9},
            },
            {"native_id": rec_a, "content_hash": kh[1], "rank": 2, "score": 0.71, "blocked": blocked},
            {"native_id": rec_c, "rank": 3, "score": 0.5, "blocked": dict(blocked, mode="enforce")},
        ],
    }
    in_alice = dict(read, seq=43, scope={"user_id": alice}, run={"ref": run_a, "link_source": "otel"})
    in_alice.pop("page")
    in_alice.pop("total_results")
    in_alice.pop("op_id")
    write = {
        "seq": 52,
        "kind": "memory.write",
        "ts": "2026-12-12T16:41:00Z",
        "agent": "support",
        "op_id": "01JF5P1A1B2C3D4E5F6G7H8J9K",
        "run": {"ref": run_x, "link_source": "otel"},
        "store": store,
        "op": "add",
        "scope": {"agent_id": agent},
        "inputs": [{"role": "user", "hash": kh[1], "len": 212, "fps": ["k1:E_WrfB_ARGje5ywTzenRrA"]}],
        "sources": [{"kind": "user_message", "ref": "01A68YET1AEBGE4KN20G4FZMM2", "resolver": "acme-chat"}],
        "outputs": [
            {
                "native_id": rec_a2,
                "event": "ADD",
                "content_hash": kh[1],
                "fps": ["k1:Pe5GOz7xaCeAKw9Y6-WiPQ"],
            },
            {
                "native_id": rec_b,
                "event": "UPDATE",
                "content_hash": kh[0],
                "fps": ["k1:E_WrfB_ARGje5ywTzenRrA"],
                "attr": {"key_hash": kh[0], "value_hash": kh[1]},
                "native_version_ref": "v7",
                "labels": [{"category": "health", "confidence": "low"}],
            },
        ],
        "model": {"llm": "ollama/qwen2.5:3b", "embedder": "ollama/nomic-embed-text"},
        "meta_keys": ["category"],
        "status": "ok",
    }
    failed = dict(write, seq=53, status="error", error_class="timeout")
    failed.pop("outputs")

    def h(n: int) -> str:  # stands in for the entry's (salted) payload hash
        return sha256(b"residual-vector-%d" % n).hex()

    cases = []

    def case(name, entry, command_id, erased):
        r = residual(entry, command_id, erased)
        cases.append(
            {
                "name": name,
                "entry": entry,
                "command_id": command_id,
                "erased": erased,
                "residual": None if r is None else r.decode(),
            }
        )
        return r

    e1 = {"seq": 41, "kind": "memory.read", "payload_hash": h(1), "payload": read}
    r1 = case(
        "read in bob's scope: alice's result goes, bob's and carol's stay with their verdicts, scope kept",
        e1,
        cmd1,
        x_alice,
    )
    case(
        "read in alice's scope by her run: scope and run go",
        {"seq": 43, "kind": "memory.read", "payload_hash": h(2), "payload": in_alice},
        cmd1,
        x_alice,
    )
    case(
        "write: alice's output goes; inputs, sources and meta_keys go; scope kept",
        {"seq": 52, "kind": "memory.write", "payload_hash": h(3), "payload": write},
        cmd1,
        x_alice,
    )
    case(
        "write in alice's scope: its record of hers is erased, another memory of hers still uses her user id (not in erased), so the scope stays",
        {
            "seq": 54,
            "kind": "memory.write",
            "payload_hash": h(6),
            "payload": dict(write, seq=54, scope={"user_id": alice}),
        },
        cmd1,
        [rec_a2, mem_a, ver_a],
    )
    case(
        "failed write: no residual",
        {"seq": 53, "kind": "memory.write", "payload_hash": h(4), "payload": failed},
        cmd1,
        x_alice,
    )
    case(
        "read whose every result is erased: no residual",
        {
            "seq": 41,
            "kind": "memory.read",
            "payload_hash": h(1),
            "payload": dict(read, results=[read["results"][1]]),
        },
        cmd1,
        x_alice,
    )
    case(
        "the first residual redacted again (carol erased): of unchanged, replaces names it",
        {"seq": 97, "kind": "redact.residual", "payload_hash": h(5), "payload": json.loads(r1)},
        cmd2,
        [rec_c],
    )
    case(
        "the first residual redacted again (bob erased, his user id unused): scope goes too",
        {"seq": 97, "kind": "redact.residual", "payload_hash": h(5), "payload": json.loads(r1)},
        cmd2,
        [rec_b, bob],
    )
    return {
        "description": "redact.residual (ledger/redact.residual.json $comment): residual = R(entry, command_id, erased), "
        "the JCS bytes as a string, or null for no residual. payload_hash values stand in for the entries' salted "
        "payload hashes: the rule copies them, it does not compute them.",
        "cases": cases,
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
    "sections": gen_sections,
    "plan_hash": gen_plan_hash,
    "residual": gen_residual,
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
