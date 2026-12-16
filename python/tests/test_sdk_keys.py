"""SDK keys, keyed hashes, JCS and sentence fingerprints against the golden vectors (issue #23,
design task 21: "Vectors match Go"). The SDK code is independent of tests/vectorref.py."""

from __future__ import annotations

import base64
import json
import logging
import pickle
import random
from datetime import date
from pathlib import Path

import pytest

from memvoy import _jcs, _keys, _text
from memvoy._errors import HashInputError, InvalidHashKeyError

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "testdata" / "vectors"


def load(group: str) -> dict:
    return json.loads((VECTORS / group / "vectors.json").read_text(encoding="utf-8"))


def _hasher(key_string: str, tenant: str | None = None) -> _keys.Hasher:
    key = _keys.parse_hash_key(key_string)
    if tenant is not None:
        key = _keys.HashKey(tenant, key.kid, key._root)
    return _keys.Hasher(key)


# --- keys/ ------------------------------------------------------------------------------------


def test_parse_mvk1_matches_vector():
    v = load("keys")
    key = _keys.parse_hash_key(v["hmac_key"])
    assert key.tenant == v["parsed"]["tenant"]
    assert key.kid == v["parsed"]["kid"]
    assert key._root.hex() == v["parsed"]["root_hex"]


@pytest.mark.parametrize("bad", load("keys")["invalid_hmac_keys"], ids=lambda b: b["why"])
def test_invalid_mvk1_rejected(bad):
    with pytest.raises(InvalidHashKeyError):
        _keys.parse_hash_key(bad["key"])


def test_purpose_keys_match_vector():
    v = load("keys")
    key = _keys.parse_hash_key(v["hmac_key"])
    assert {pk["purpose"] for pk in v["purpose_keys"]} == set(_keys.PURPOSES)
    for pk in v["purpose_keys"]:
        k = _keys.HashKey(pk.get("tenant", key.tenant), key.kid, key._root)
        assert _keys.purpose_key(k, pk["purpose"]).hex() == pk["key_hex"], pk["purpose"]


@pytest.mark.parametrize("case", load("keys")["keyed_hashes"], ids=lambda c: c["purpose"])
def test_keyed_hashes_match_vector(case):
    v = load("keys")
    h = _hasher(case.get("hmac_key", v["hmac_key"]), case.get("tenant"))
    purpose = case["purpose"]
    if purpose == "filters":
        assert _jcs.dumps(case["input_json"]).decode() == case["jcs"]
        got = h.filters(case["input_json"])
    elif purpose == "args":
        # the vector's input_description: a date becomes "date", a tuple becomes an array
        args = {"ticket": "CANARY T-1", "when": date(2026, 12, 12), "ids": (1, 2), "opts": {"x": None}}
        assert _jcs.jsonable(args) == case["input_json"]
        got = h.args(args)
    elif purpose == "host":
        assert _keys.normalize_host(case["input"]) == case["normalized"]
        got = h.host(case["input"])
    elif "normalized" in case:  # a git author email
        assert purpose == "native" and _keys.normalize_email(case["input"]) == case["normalized"]
        got = h.native(_keys.normalize_email(case["input"]))
    else:
        got = getattr(h, purpose)(case["input"])
    assert got == case["hash"]


def test_hkdf_against_rfc5869_case_1():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = _keys.hkdf_sha256(ikm, salt, info, 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_hash_key_and_hasher_never_expose_the_secret():
    v = load("keys")
    key = _keys.parse_hash_key(v["hmac_key"])
    secret_b64 = v["hmac_key"].rsplit(".", 1)[1]
    for obj in (key, _keys.Hasher(key)):
        text = repr(obj) + str(obj)
        assert secret_b64 not in text and v["parsed"]["root_hex"] not in text
        with pytest.raises(TypeError):
            pickle.dumps(obj)


def test_unhashable_inputs_raise_hash_input_error():
    h = _hasher(load("keys")["hmac_key"])
    with pytest.raises(HashInputError):
        h.content("lone \ud800 surrogate")
    with pytest.raises(HashInputError):
        h.native(123)  # type: ignore[arg-type]
    with pytest.raises(HashInputError):
        h.filters({"a": float("nan")})
    with pytest.raises(HashInputError):
        h.args({"n": 2**53})
    with pytest.raises(HashInputError):
        h.args("not an object")
    with pytest.raises(HashInputError):
        h.fingerprints(b"bytes")  # type: ignore[arg-type]


def test_hash_errors_carry_no_input():
    h = _hasher(load("keys")["hmac_key"])
    canary = "CANARY-keys-7f3a"
    for call in (
        lambda: h.content(canary + "\ud800"),
        lambda: h.filters({canary: float("inf")}),
        lambda: h.args({canary: [2**60]}),
    ):
        with pytest.raises(HashInputError) as exc:
            call()
        assert canary not in str(exc.value) and canary not in repr(exc.value)


# --- JCS of Python values ---------------------------------------------------------------------


def _strict_loads(text: str) -> object:
    def pairs(items: list) -> dict:
        d = dict(items)
        assert len(d) == len(items)
        return d

    return json.loads(text, object_pairs_hook=pairs)


@pytest.mark.parametrize("case", load("jcs")["cases"], ids=lambda c: c["name"])
def test_jcs_cases_match_vector(case):
    out = _jcs.dumps(_strict_loads(case["input"]))
    assert out.decode("utf-8") == case["canonical"]


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (0.0, "0"),
        (-0.0, "0"),
        (1.5, "1.5"),
        (-1.5, "-1.5"),
        (100.0, "100"),
        (0.002, "0.002"),
        (1e-7, "1e-7"),
        (-1.25e-10, "-1.25e-10"),
        (0.000001, "0.000001"),
        (123456.789, "123456.789"),
        (2.0**53 - 1, "9007199254740991"),
        (5e-324, "5e-324"),
    ],
)
def test_jcs_number_formatting(value, text):
    assert _jcs.dumps([value]) == f"[{text}]".encode()


@pytest.mark.parametrize(
    "value",
    [
        [float("nan")],
        [float("inf")],
        [2**53],
        [-(2**53)],
        [1e20],
        ["\udc00"],
        {"\ud800": 1},
        {1: "int key"},
        [object()],
        "top-level string",
        None,
        7,
    ],
)
def test_jcs_rejects(value):
    with pytest.raises(HashInputError):
        _jcs.dumps(value)


def test_jcs_rejects_deep_nesting_and_cycles():
    deep: list = []
    cur = deep
    for _ in range(_jcs.MAX_DEPTH + 1):
        cur.append([])
        cur = cur[0]
    with pytest.raises(HashInputError):
        _jcs.dumps(deep)
    cyclic: list = []
    cyclic.append(cyclic)
    with pytest.raises(HashInputError):
        _jcs.dumps(cyclic)
    with pytest.raises(HashInputError):
        _jcs.jsonable(cyclic)


def test_jsonable_type_names():
    assert _jcs.jsonable({"s": {1, 2}, "k": {1: "x"}, "b": b"x", "t": (True, None)}) == {
        "s": "set",
        "k": "dict",
        "b": "bytes",
        "t": [True, None],
    }


# --- fingerprints/ ----------------------------------------------------------------------------


@pytest.mark.parametrize("case", load("fingerprints")["cases"], ids=lambda c: c["name"])
def test_fingerprints_match_vector(case):
    v = load("fingerprints")
    h = _hasher(v["hmac_key"])
    fps = h.fingerprints(case["text"])
    if "fps" not in case:  # cap cases pin count, first and last
        assert (len(fps), fps[0], fps[-1]) == (case["sentences_count"], case["first"], case["last"])
        return
    assert fps == case["fps"]
    if "sentences" in case:
        kept = list(dict.fromkeys(_text.sentences(case["text"])))[: _text.MAX_SENTENCES]
        assert kept == case["sentences"]
        assert [h.sentence(s) for s in kept] == case["fps"]


def test_unicode_version_pinned():
    assert load("fingerprints")["unicode_version"] == _text.UNICODE_VERSION == "15.1.0"


def test_vendored_unicode_files_match_testdata():
    """The wheel ships its own copy of the case-fold table and the Unicode licence."""
    pkg = Path(_text.__file__).parent / "_unicode"
    for name in ("casefold-15.1.0.txt", "LICENSE"):
        assert (pkg / name).read_bytes() == (ROOT / "testdata" / "unicode" / name).read_bytes(), name


def test_casefold_fast_path_equals_vendored_table():
    """Whichever path this interpreter uses, every code point folds exactly as the 15.1.0 table says."""
    table = _text.casefold_table()
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        c = chr(cp)
        assert _text.casefold(c) == table.get(cp, c), hex(cp)


def test_str_split_whitespace_is_white_space_plus_four_controls():
    """normalize() collapses with str.split() unless U+001C-U+001F occur; this checks that str.split()
    whitespace minus those four is exactly the explicit Unicode White_Space class, on this interpreter."""
    for cp in range(0x110000):
        c = chr(cp)
        python_ws = c.isspace() and not 0x1C <= cp <= 0x1F
        assert python_ws == bool(_text._WS_RUN.fullmatch(c)), hex(cp)
    assert _text.normalize("canary  record\x1eseparator kept") == "canary record\x1eseparator kept"


def test_casefold_table_is_full_folding_only():
    table = _text.casefold_table()
    assert table[ord("ß")] == "ss"  # status F
    assert table[ord("A")] == "a"  # status C
    assert ord("İ") in table and table[ord("İ")] == "i̇"  # F, not the Turkic T mapping
    assert len(table) == 1530


def test_fingerprints_pause_is_called_per_sentence_and_changes_nothing():
    h = _hasher(load("fingerprints")["hmac_key"])
    text = "First sentence here, long enough. Second one, also long enough. Third, the same."
    calls: list[None] = []
    assert h.fingerprints(text, lambda: calls.append(None)) == h.fingerprints(text)
    assert len(calls) == 3


def test_fingerprints_never_log_text(caplog):
    caplog.set_level(logging.DEBUG)
    h = _hasher(load("fingerprints")["hmac_key"])
    h.fingerprints("CANARY-fp-7f3a sentence long enough. Another CANARY-fp-7f3a line here.")
    h.content("CANARY-fp-7f3a")
    assert "CANARY-fp-7f3a" not in caplog.text


def test_fingerprint_shape():
    h = _hasher(load("fingerprints")["hmac_key"])
    fp = h.fingerprints("CANARY a sentence that is long enough.")[0]
    assert fp.startswith("k1:") and len(base64.urlsafe_b64decode(fp[3:] + "==")) == 16


def test_vendored_table_records_pinned_upstream_hash():
    """Both copies name the upstream URL and the SHA-256 that gen_casefold.py checks."""
    import gen_casefold

    for path in gen_casefold.OUTPUTS:
        lines = path.read_text(encoding="utf-8").splitlines()
        assert lines[1] == "# " + gen_casefold.SOURCE_URL
        assert lines[2] == "# SHA-256 of that file: " + gen_casefold.PINNED_SHA256


def test_vendored_table_is_exactly_what_the_generator_writes():
    """Header plus C/F rows, re-rendered from the table's own rows, reproduces the file byte for byte."""
    import gen_casefold

    path = gen_casefold.OUTPUTS[0]
    rows = [line for line in path.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    expected = gen_casefold.header(gen_casefold.PINNED_SHA256) + "".join(r + "\n" for r in rows)
    assert path.read_text(encoding="utf-8") == expected


def test_generator_keeps_statuses_c_and_f_only():
    import gen_casefold

    upstream = (
        "# CaseFolding-15.1.0.txt\n"
        "0041; C; 0061; # LATIN CAPITAL LETTER A\n"
        "00DF; F; 0073 0073; # LATIN SMALL LETTER SHARP S\n"
        "1E9E; S; 00DF; # LATIN CAPITAL LETTER SHARP S\n"
        "0049; T; 0131; # LATIN CAPITAL LETTER I\n"
    )
    assert gen_casefold.full_folding(upstream) == ["0041; 0061", "00DF; 0073 0073"]
    with pytest.raises(SystemExit):
        gen_casefold.render(upstream.encode())  # not the pinned upstream file


def _split_by_lines(text: str) -> list[str]:
    """The line-based definition of the split, kept as the reference for the one-pass scanner."""
    pieces: list[str] = []
    for line in _text._LINE_BREAK.split(text.replace("\r\n", "\n")):
        m = _text._BULLET.match(line)
        start = m.end() if m else 0
        for end in _text._SENTENCE_END.finditer(line, start):
            pieces.append(line[start : end.start() + 1])
            start = end.end()
        pieces.append(line[start:])
    return pieces


def test_one_pass_split_matches_the_line_based_definition():
    """Review #45 round 2: the lazy split must give the same pieces as splitting lines first."""
    alphabet = list("ab .!?-*+1)\n\r。！？\t•‣◦▪\xb7x7  \x0b\x0c\x85　\xa0")
    alphabet += ["\r\n", "12. ", "- ", "  * ", "999) ", "1234. ", " "]
    rng = random.Random(45)
    for _ in range(50_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        assert _text.split(text) == _split_by_lines(text), repr(text)


def test_fingerprints_stop_reading_a_long_text_at_the_cap():
    hasher = _hasher(
        "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="
    )
    head = " ".join(f"Sentence number {i} about green tea." for i in range(300))
    text = head + " " + "x" * 5_000_000  # one 5 MB piece past the 256th fingerprint
    assert hasher.fingerprints(text) == hasher.fingerprints(head)
    assert len(hasher.fingerprints(text)) == 256
