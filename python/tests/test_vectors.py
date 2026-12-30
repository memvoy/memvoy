"""Python side of the cross-language golden vectors (issue #2).

Recomputes every file in testdata/vectors with tests/vectorref.py and checks it byte for byte,
then cross-checks the primitives against independent libraries. The Go side lives in
go/internal/vectorcheck and reads the same files.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import unicodedata

import jsonschema
import pytest
import rfc8785
import vectorref as ref
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from referencing import Registry, Resource


def load(group: str) -> dict:
    return json.loads((ref.VECTORS / group / "vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("group", sorted(ref.GROUPS))
def test_vectors_are_reproducible(group):
    committed = (ref.VECTORS / group / "vectors.json").read_text(encoding="utf-8")
    assert ref.render(ref.GROUPS[group]()) == committed, "run: python -I python/tests/vectorref.py --write"


def test_jcs_cases():
    v = load("jcs")
    for c in v["cases"]:
        out = ref.jcs_bytes(c["input"].encode())
        assert out.decode() == c["canonical"], c["name"]
        assert ref.sha256(out).hex() == c["sha256"], c["name"]
        assert ref.jcs_bytes(out) == out, f"{c['name']}: canonical output must re-canonicalize to itself"
    for c in v["must_reject"]:
        with pytest.raises((ValueError, UnicodeDecodeError)):
            ref.jcs_bytes(base64.b64decode(c["input_b64"]))


def test_hkdf_matches_cryptography():
    v = load("keys")
    root = bytes.fromhex(v["parsed"]["root_hex"])
    for pk in v["purpose_keys"]:
        tenant = pk.get("tenant", v["parsed"]["tenant"])
        info = f"memvoy/v1/{pk['purpose']}/{tenant}".encode()
        okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"memvoy/hkdf/v1", info=info).derive(root)
        assert okm.hex() == pk["key_hex"], pk["purpose"]


def test_invalid_hmac_keys_rejected():
    for bad in load("keys")["invalid_hmac_keys"]:
        with pytest.raises(ValueError):
            ref.parse_mvk1(bad["key"])


def test_casefold_table_matches_interpreter_where_versions_agree():
    """The vendored Unicode 15.1 table equals str.casefold on an interpreter with Unicode >= 15.0
    (15.1 added no case mappings), which checks the table was transcribed correctly."""
    if tuple(int(x) for x in unicodedata.unidata_version.split(".")[:2]) < (15, 0):
        pytest.skip(f"interpreter Unicode {unicodedata.unidata_version}")
    for cp in range(sys.maxunicode + 1):
        c = chr(cp)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        assert ref.casefold(c) == c.casefold(), hex(cp)


def test_fingerprints_unicode_pinned():
    v = load("fingerprints")
    assert v["unicode_version"] == ref.UNICODE_VERSION == "15.1.0"
    for c in v["cases"]:
        if "sentences" in c:
            assert [len(s) for s in c["sentences"]] == c["lengths"]
            assert all(n >= ref.MIN_CHARS for n in c["lengths"])
            assert len(set(c["fps"])) == len(c["fps"])
            assert all(len(fp) == 3 + 22 for fp in c["fps"])


def test_merkle_compact_range_folds_to_root():
    for t in load("merkle")["trees"]:
        rng = [bytes.fromhex(h) for h in t["compact_range"]]
        assert ref.root_from_range(rng).hex() == t["root"]
        assert len(rng) == bin(t["size"]).count("1")


def test_entry_chain_links_and_standalone_entries():
    v = load("entry")
    prev = "0" * 64
    for e in v["entries"]:
        assert e["entry"]["prev_hash"] == prev
        prev = e["entry_hash"]
    for e in v["entries"] + v["standalone"]:
        salt = base64.b64decode(e["salt_b64"])
        assert ref.payload_hash(salt, e["payload_jcs"].encode()).hex() == e["entry"]["payload_hash"]
        assert ref.jcs_bytes(e["entry_jcs"].encode()).decode() == e["entry_jcs"]
        assert ref.sha256(b"\x00" + e["entry_jcs"].encode()).hex() == e["entry_hash"]


def _verify_note(note: str, name: str, pub: bytes) -> bool:
    body, sep, sigline = note.rpartition("\n\n— ")
    if not sep:
        return False
    signame, sig_b64 = sigline.rstrip("\n").split(" ")
    raw = base64.b64decode(sig_b64)
    if signame != name or raw[:4] != ref.note_key_id(name, pub):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(raw[4:], (body + "\n").encode())
    except InvalidSignature:
        return False
    return True


def test_notes_verify_and_tampering_fails():
    v = load("note")
    trees = {t["size"]: t for t in load("merkle")["trees"]}
    leaves = load("merkle")["leaves"]
    name, pub = v["key"]["name"], bytes.fromhex(v["key"]["public_hex"])
    for cp in v["checkpoints"]:
        assert cp["note"].startswith(cp["body"])
        assert _verify_note(cp["note"], name, pub)
        _, size, root, chain, _ = cp["body"].splitlines()
        assert base64.b64decode(root).hex() == trees[int(size)]["root"]
        assert chain == "chain " + leaves[int(size) - 1]
    for bad in v["invalid_notes"]:
        assert not _verify_note(bad["note"], name, pub), bad["why"]


def test_signatures_and_negatives():
    v = load("signatures")
    c, g = v["command"], v["view_grant"]
    cpub, gpub = bytes.fromhex(c["public_hex"]), bytes.fromhex(g["public_hex"])
    assert ref.verify_command(cpub, c["command"], c["signature"])
    assert ref.open_grant(gpub, g["token"]) == g["body"]
    for bad in v["invalid_commands"]:
        assert not ref.verify_command(cpub, bad["command"], bad["signature"]), bad["why"]
    for bad in v["invalid_grant_tokens"]:
        assert ref.open_grant(gpub, bad["token"]) is None, bad["why"]


def test_residual_vectors():
    """Each case's entry payload is valid as ledgered, each residual is canonical, valid against the
    redact.residual schema and free of every erased ref (the rule itself is checked by recomputing the
    group, and from the rule's text by go/internal/vectorcheck)."""
    root = ref.ROOT / "schemas" / "v2"
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in root.rglob("*.json")]
    registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)

    def validator(kind):
        schema = json.loads((root / "ledger" / f"{kind}.json").read_text(encoding="utf-8"))
        return jsonschema.Draft202012Validator(schema, registry=registry)

    cases = load("residual")["cases"]
    assert any(c["residual"] is None for c in cases) and any(
        c["entry"]["kind"] == "redact.residual" for c in cases
    )
    for c in cases:
        assert not list(validator(c["entry"]["kind"]).iter_errors(c["entry"]["payload"])), c["name"]
        if c["residual"] is None:
            continue
        raw = c["residual"].encode()
        assert rfc8785.dumps(json.loads(raw)) == raw, c["name"]
        assert not list(validator("redact.residual").iter_errors(json.loads(raw))), c["name"]
        assert not [x for x in c["erased"] if x.encode() in raw], c["name"]


def test_plan_hash_vectors():
    """Each case's entries are valid plan.create payloads, and P rebuilt from them by the rule hashes to
    the plan_hash every entry carries (plan.create $comment)."""
    root = ref.ROOT / "schemas" / "v2"
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in root.rglob("*.json")]
    registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
    schema = json.loads((root / "ledger" / "plan.create.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema, registry=registry)
    for case in load("plan_hash")["cases"]:
        entries = case["entries"]
        for e in entries:
            assert not list(validator.iter_errors(e)), case["name"]
        chunks = sorted(entries, key=lambda e: e["chunk"]["i"])
        p = {
            "plan_kind": chunks[0]["plan_kind"],
            "expires_at": chunks[0]["expires_at"],
            "items": sorted((it for e in chunks for it in e["items"]), key=lambda it: it["n"]),
            "counts": chunks[0].get("counts", {}),
            "refused": [r for e in chunks for r in e.get("refused", [])],
            "derived": [d for e in chunks for d in e.get("derived", [])],
        }
        for k in ("subject_hashes", "notices"):
            if k in chunks[0]:
                p[k] = chunks[0][k]
        body = rfc8785.dumps(p)
        assert body.decode() == case["jcs"], case["name"]
        digest = hashlib.sha256(b"memvoy-plan-v1\n" + body).hexdigest()
        assert digest == case["plan_hash"] and {e["plan_hash"] for e in entries} == {digest}, case["name"]
