"""Python side of the cross-language golden vectors (issue #2).

Recomputes every file in testdata/vectors with tests/vectorref.py and checks it byte for byte,
then cross-checks the primitives against independent libraries. The Go side lives in
go/internal/vectorcheck and reads the same files.
"""

from __future__ import annotations

import base64
import json

import pytest
import vectorref as ref
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def load(group: str) -> dict:
    return json.loads((ref.VECTORS / group / "vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("group", sorted(ref.GROUPS))
def test_vectors_are_reproducible(group):
    committed = (ref.VECTORS / group / "vectors.json").read_text(encoding="utf-8")
    assert ref.render(ref.GROUPS[group]()) == committed, "run: python -I python/tests/vectorref.py --write"


def test_jcs_cases():
    for c in load("jcs")["cases"]:
        out = ref.jcs(json.loads(c["input"]))
        assert out.decode() == c["canonical"], c["name"]
        assert ref.sha256(out).hex() == c["sha256"], c["name"]


def test_hkdf_matches_cryptography():
    v = load("keys")
    root = bytes.fromhex(v["parsed"]["root_hex"])
    for pk in v["purpose_keys"]:
        info = f"memvoy/v1/{pk['purpose']}/{v['parsed']['tenant']}".encode()
        okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"memvoy/hkdf/v1", info=info).derive(root)
        assert okm.hex() == pk["key_hex"], pk["purpose"]


def test_invalid_hmac_keys_rejected():
    for bad in load("keys")["invalid_hmac_keys"]:
        with pytest.raises(ValueError):
            ref.parse_mvk1(bad)


def test_merkle_compact_range_folds_to_root():
    v = load("merkle")
    for t in v["trees"]:
        rng = [bytes.fromhex(h) for h in t["compact_range"]]
        assert ref.root_from_range(rng).hex() == t["root"]
        assert len(rng) == bin(t["size"]).count("1")


def test_entry_chain_links():
    entries = load("entry")["entries"]
    prev = "0" * 64
    for e in entries:
        assert e["entry"]["prev_hash"] == prev
        salt = base64.b64decode(e["salt_b64"])
        assert ref.payload_hash(salt, e["payload_jcs"].encode()).hex() == e["entry"]["payload_hash"]
        prev = e["entry_hash"]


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
    name, pub = v["key"]["name"], bytes.fromhex(v["key"]["public_hex"])
    for cp in v["checkpoints"]:
        assert cp["note"].startswith(cp["body"])
        assert _verify_note(cp["note"], name, pub)
    for bad in v["invalid_notes"]:
        assert not _verify_note(bad["note"], name, pub), bad["why"]


def test_command_and_grant_signatures_verify():
    v = load("signatures")
    c = v["command"]
    sig = base64.urlsafe_b64decode(c["signature"] + "==")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(c["public_hex"])).verify(
        sig, b"memvoy-command-v1\n" + c["jcs"].encode()
    )
    g = v["view_grant"]
    body_b64, sig_b64 = g["token"].split(".")
    body = base64.urlsafe_b64decode(body_b64 + "==")
    assert json.loads(body) == g["body"] and ref.jcs(g["body"]) == body
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(g["public_hex"])).verify(
        base64.urlsafe_b64decode(sig_b64 + "=="), b"memvoy-view-grant-v1\n" + body
    )


def test_fingerprint_vectors_have_no_short_or_duplicate_sentences():
    for c in load("fingerprints")["cases"]:
        if "sentences" in c:
            assert all(len(s) >= ref.MIN_CHARS for s in c["sentences"])
            assert len(set(c["fps"])) == len(c["fps"])
            assert all(len(fp) == 3 + 22 for fp in c["fps"])
