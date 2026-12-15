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
import unicodedata

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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


# --- §9.4 keys, keyed hashes, fingerprints ---------------------------------------------


def parse_mvk1(s: str) -> tuple[str, int, bytes]:
    """MEMVOY_HMAC_KEY = mvk1.<tenant>.<kid>.<base64 secret> (design 9.1)."""
    tag, tenant, kid, secret = s.split(".", 3)
    if tag != "mvk1" or not kid.isdigit() or int(kid) < 1:
        raise ValueError("bad key")
    raw = base64.b64decode(secret, validate=True)
    if len(raw) != 32:
        raise ValueError("bad key")
    return tenant, int(kid), raw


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


LINE_BREAKS = re.compile(r"\r\n|[\n\r\u2028\u2029]")
BULLET = re.compile(r"^\s*(?:[-*+•‣◦▪·]|\d{1,3}[.)])\s+")
SENTENCE_END = re.compile(r"(?<=[.!?。！？])\s+")
WS = re.compile(r"\s+")
STRIP = " \"'“”‘’„«»‹›()[]{}<>.,;:!?。"
MIN_CHARS, MAX_SENTENCES = 12, 256


def split_sentences(text: str) -> list[str]:
    out = []
    for line in LINE_BREAKS.split(text):
        line = BULLET.sub("", line, count=1)
        out.extend(SENTENCE_END.split(line))
    return out


def normalize(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).casefold()
    s = WS.sub(" ", s)  # Python's \s matches Unicode whitespace for str patterns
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
        "[0,-0,1,-1,4.5,0.1,1e30,1e-7,333333333.33333329,1E21,1e20,9007199254740991,-9007199254740991,0.000001,123456789012345680000.0]",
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
]

FP_CASES = [
    ("simple", "CANARY first sentence here. CANARY second sentence here!"),
    ("short-dropped", "Too short. CANARY this sentence is long enough."),
    (
        "bullets",
        "- CANARY bullet one is long\n* CANARY bullet two is long\n1. CANARY numbered item long\n2) CANARY numbered two long",
    ),
    ("normalize", "  “CANARY  Mixed\tCASE   Sentence”!!  "),
    ("nfkc-casefold", "CANARY ＦＵＬＬＷＩＤＴＨ and Straße text"),
    (
        "cjk-and-breaks",
        "CANARY 文章のひとつめです。 CANARY second line follows\r\nCANARY third line\u2028CANARY fourth after LS\rCANARY fifth after CR",
    ),
    ("duplicates", "CANARY repeated sentence. canary   REPEATED sentence! CANARY another sentence."),
    ("brackets", "(CANARY [bracketed] sentence)... <CANARY angle sentence>"),
    ("no-sentence-break-without-space", "CANARY v1.2.3 is the version.Next part is glued"),
    ("empty", ""),
]


def gen_keys() -> dict:
    key_string = f"mvk1.{TENANT}.1.{b64(TEST_ROOT)}"
    tenant, kid, root = parse_mvk1(key_string)
    purposes = ["content", "sentence", "query", "filters", "native", "args", "host", "subject", "attr"]
    pkeys = [{"purpose": p, "key_hex": purpose_key(root, p, tenant).hex()} for p in purposes]
    k = {p: purpose_key(root, p, tenant) for p in purposes}
    hashes = [
        {
            "purpose": "content",
            "input": "CANARY memory text é中",
            "hash": keyed_hash(k["content"], kid, "CANARY memory text é中".encode()),
        },
        {"purpose": "query", "input": "CANARY query", "hash": keyed_hash(k["query"], kid, b"CANARY query")},
        {
            "purpose": "native",
            "input": "jane@example.com",
            "hash": keyed_hash(k["native"], kid, b"jane@example.com"),
        },
        {"purpose": "host", "input": "build-01", "hash": keyed_hash(k["host"], kid, b"build-01")},
        {"purpose": "content", "input": "", "hash": keyed_hash(k["content"], kid, b"")},
    ]
    obj = {"b": [1, 2], "a": "CANARY filter"}
    hashes.append(
        {
            "purpose": "filters",
            "input_json": obj,
            "jcs": jcs(obj).decode(),
            "hash": keyed_hash(k["filters"], kid, jcs(obj)),
        }
    )
    return {
        "description": "Design 9.1/9.4: mvk1 key string, HKDF-SHA256 purpose keys, keyed hashes k<kid>:base64url(HMAC-SHA256). Test key only.",
        "hmac_key": key_string,
        "parsed": {"tenant": tenant, "kid": kid, "root_hex": root.hex()},
        "hkdf": {"salt": "memvoy/hkdf/v1", "info_format": "memvoy/v1/<purpose>/<tenant>", "length": 32},
        "purpose_keys": pkeys,
        "keyed_hashes": hashes,
        "invalid_hmac_keys": [
            f"mvk2.{TENANT}.1.{b64(TEST_ROOT)}",
            f"mvk1.{TENANT}.0.{b64(TEST_ROOT)}",
            f"mvk1.{TENANT}.1.{b64(TEST_ROOT[:16])}",
            f"mvk1.{TENANT}.1",
        ],
    }


def gen_fingerprints() -> dict:
    tenant, kid, root = parse_mvk1(gen_keys()["hmac_key"])
    key = purpose_key(root, "sentence", tenant)
    cases = []
    for name, text in FP_CASES:
        kept, fps = fingerprints(key, kid, text)
        cases.append({"name": name, "text": text, "sentences": kept, "fps": fps})
    long = " ".join(f"CANARY sentence number {i:04d}." for i in range(300))
    kept, fps = fingerprints(key, kid, long)
    cases.append(
        {"name": "cap-256", "text": long, "sentences_count": len(kept), "first": fps[0], "last": fps[-1]}
    )
    return {
        "description": "Design 9.4 / PC-15: split, normalize, keep >= 12 chars, dedupe, first 256; fp = HMAC(K_sentence)[0:16]. Python and future SDKs only (the Go control plane never holds the hash key, PC-21).",
        "hmac_key": gen_keys()["hmac_key"],
        "cases": cases,
    }


def gen_jcs() -> dict:
    cases = []
    for name, text in JCS_CASES:
        out = jcs(json.loads(text))
        cases.append({"name": name, "input": text, "canonical": out.decode(), "sha256": sha256(out).hex()})
    return {
        "description": "RFC 8785 canonical JSON (design 5.13). 'input' is JSON text; 'canonical' is the UTF-8 output.",
        "cases": cases,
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
        salt = sha256(b"salt" + seq.to_bytes(8, "big"))
        pbytes = jcs(payload)
        refs = sorted({"01JF3Q8M2N4P6R8T0V2X4Z6B8D", f"01JF3Q8M2N4P6R8T0V2X4Z{seq % 10}B8D"})
        entry = {
            "alg": "sha256",
            "at": f"2026-12-12T15:02:{seq % 60:02d}.{seq:06d}Z",
            "kind": payload["kind"],
            "payload_hash": payload_hash(salt, pbytes).hex(),
            "prev_hash": prev.hex(),
            "refs": refs,
            "schema_version": 1,
            "seq": seq,
            "tenant": TENANT,
            "v": 1,
        }
        h = entry_hash(entry)
        out.append(
            {
                "entry": entry,
                "entry_jcs": jcs(entry).decode(),
                "entry_hash": h.hex(),
                "salt_b64": b64(salt),
                "payload_jcs": pbytes.decode(),
            }
        )
        prev = h
    return out


def gen_entry() -> dict:
    return {
        "description": "Design 7.2: payload_hash = SHA-256(0x02||salt||JCS(payload)); entry_hash = SHA-256(0x00||JCS(entry_object)); prev_hash of seq 0 is 64 zeros.",
        "entries": chain(5),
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


def gen_signatures() -> dict:
    _, cpub = ed25519(COMMAND_SEED)
    _, gpub = ed25519(GRANT_SEED)
    command = json.loads((ROOT / "testdata/schemas/command/valid-14.2-example.json").read_text())
    grant = json.loads((ROOT / "testdata/schemas/view-grant/valid-memory.json").read_text())
    return {
        "description": "Command: Ed25519 over 'memvoy-command-v1\\n'||JCS(command), base64url no padding (14.2). View grant token: base64url(JCS(body)) '.' base64url(Ed25519 over 'memvoy-view-grant-v1\\n'||JCS(body)) (12.2). Test keys only.",
        "command": {
            "seed_hex": COMMAND_SEED.hex(),
            "public_hex": cpub.hex(),
            "key_name": "memvoy-command-202612",
            "command": command,
            "jcs": jcs(command).decode(),
            "signature": sign_command(COMMAND_SEED, command),
        },
        "view_grant": {
            "seed_hex": GRANT_SEED.hex(),
            "public_hex": gpub.hex(),
            "body": grant,
            "token": grant_token(GRANT_SEED, grant),
        },
    }


GROUPS = {
    "jcs": gen_jcs,
    "keys": gen_keys,
    "fingerprints": gen_fingerprints,
    "entry": gen_entry,
    "merkle": gen_merkle,
    "note": gen_note,
    "signatures": gen_signatures,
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
