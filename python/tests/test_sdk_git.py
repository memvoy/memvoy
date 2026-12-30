"""Sections splitter and git store.ref for file/git memory (design 9.3, issue #31) against the golden
vectors in testdata/vectors/sections and testdata/vectors/store_ref (git cases)."""

from __future__ import annotations

import base64
import json
import logging
import random
from pathlib import Path

import pytest
import vectorref

import memvoy
from memvoy import _keys, _storeref
from memvoy._errors import NotUtf8Error
from memvoy.git import GIT_COLLECTION, Section, repo_store_ref, split_sections

VECTORS = Path(__file__).resolve().parents[2] / "testdata/vectors"
SECTIONS = json.loads((VECTORS / "sections/vectors.json").read_text("utf-8"))
REFS = json.loads((VECTORS / "store_ref/vectors.json").read_text("utf-8"))
HASHER = _keys.Hasher(_keys.parse_hash_key(SECTIONS["hmac_key"]))
# repo_store_ref takes the origin URL only: the remote-less install-id form is memvoy-hook's
GIT_CASES = [c for c in REFS["cases"] if c["provider"] == "git" and "machine" not in c["config"]]


@pytest.mark.parametrize("case", SECTIONS["cases"], ids=lambda c: c["name"])
def test_sections_match_vector(case):
    got = split_sections(case["path"], case["text"].encode("utf-8"))
    assert [
        {
            "native_id": s.native_id,
            "level": s.level,
            "text": s.text,
            "content_hash": HASHER.content(s.text),
            "native_hash": HASHER.native(s.native_id),
        }
        for s in got
    ] == case["sections"]
    assert all(s.native_id == f"{case['path']}#{s.slug}" for s in got)


@pytest.mark.parametrize("raw", SECTIONS["must_reject_b64"])
def test_non_utf8_file_is_rejected_not_emptied(raw):
    with pytest.raises(NotUtf8Error) as exc:
        split_sections("CLAUDE.md", base64.b64decode(raw))
    assert str(exc.value) == "memory file is not UTF-8"


def test_line_endings_and_bom_do_not_change_hashes():
    by_name = {c["name"]: c["sections"] for c in SECTIONS["cases"]}
    assert by_name["basic"] == by_name["crlf"] == by_name["bom"]


def test_sdk_agrees_with_reference_on_random_files():
    """Differential fuzz against the independent README implementation in vectorref.py."""
    rnd = random.Random(31)
    pieces = [
        "#",
        "##",
        "#######",
        " ",
        "   ",
        "    ",
        "\t",
        "\n",
        "\r\n",
        "\r",
        "```",
        "````",
        "~~~",
        "`",
        "~",
        "A",
        "a",
        "-",
        "_",
        "!",
        "\u00e9",
        "e\u0301",
        "\U0001f680",
        "1",
        "x y",
        "\ufeff",
    ]
    for _ in range(4000):
        text = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 30)))
        want = vectorref.ref_sections("M.md", text.encode("utf-8"))
        got = [(s.native_id, s.level, s.text) for s in split_sections("M.md", text.encode("utf-8"))]
        assert got == want, repr(text)


def test_sdk_agrees_with_reference_on_random_git_urls():
    rnd = random.Random(3131)
    pieces = [
        "https://",
        "HTTP://",
        "ssh://",
        "git://",
        "git+ssh://",
        "file://",
        "ftp://",
        "git@",
        "u:",
        "CANARY",
        "@",
        "github.com",
        "GitHub.com.",
        ":",
        "22",
        "443",
        "2222",
        "/",
        "//",
        "o",
        "r",
        ".git",
        "..",
        ".",
        "?",
        "#",
        "%41",
        "%zz",
        "[",
        "]",
        "::1",
        "\u00e9",
        "~u",
    ]
    for _ in range(4000):
        url = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 8)))
        assert _storeref.endpoint("git", {"url": url}) == vectorref.ref_endpoint("git", {"url": url}), url


def test_repo_store_ref_matches_vectors_and_override():
    rhasher = _keys.Hasher(_keys.parse_hash_key(REFS["hmac_key"]))
    for case in GIT_CASES:
        assert repo_store_ref(case["config"]["url"], rhasher) == case["ref"]
        assert case["ref"].startswith("git:")
    forced = GIT_CASES[0]["ref"]
    assert repo_store_ref("https://github.com/other/repo", rhasher, override=forced) == forced
    # https, scp and ssh spellings of one repo are one store; the default collection is "files"
    same = {c["ref"] for c in GIT_CASES if c["endpoint"] == "github.com/o/r"}
    assert len(same) == 1 and len([c for c in GIT_CASES if c["endpoint"] == "github.com/o/r"]) >= 5
    assert memvoy.store_ref("git", {"url": "git@github.com:o/r.git"}, hmac_key=REFS["hmac_key"]) in same
    assert GIT_COLLECTION == "files"


def test_origin_token_reaches_no_ref_error_or_log(caplog):
    """CANARY token in every position of the origin URL: never in a ref, an exception or a log line."""
    caplog.set_level(logging.DEBUG)
    _storeref._warned = False
    urls = [
        "https://x-access-token:CANARY@github.com/o/r.git",
        "https://CANARY@github.com/o/r.git",
        "https://u:CANARY/x@github.com/o/r.git",
        "https://u:CANARY?x@github.com/o/r.git",
        "https://u:CANARY#x@github.com/o/r.git",
        "https://u:CANARY%zz@github.com/o/r.git",
        "https://u:CANARY@github.com:99999/o/r.git",
        "ssh://CANARY@github.com/o/r.git",
        "CANARY:pw@github.com:o/r.git",
        "u:CANARY@github.com:o/r.git",
        "CANARY",
        "file://CANARY/x",
        "\ud800CANARY",
    ]
    refs = [repo_store_ref(url, HASHER) for url in urls]
    assert all(_storeref.REF_SHAPE.fullmatch(r) and "CANARY" not in r for r in refs)
    assert len(set(refs[:2] + refs[7:8])) == 1  # the token never changes which store it is
    assert "CANARY" not in caplog.text
    assert [r.getMessage() for r in caplog.records] == [
        "memvoy: store address not recognised, store ref uses 'unparsed' (reported once)"
    ]
    assert all("CANARY" not in _storeref.endpoint("git", {"url": url}) for url in urls)


def test_section_is_frozen():
    s = Section("CLAUDE.md#a", "a", 1, "# A")
    with pytest.raises(AttributeError):
        s.text = "x"  # type: ignore[misc]


def test_split_refuses_another_unicode_version(monkeypatch):
    import memvoy.git as git
    from memvoy._text import UnicodeVersionError

    monkeypatch.setattr(git, "UNICODE_OK", False)
    with pytest.raises(UnicodeVersionError):
        split_sections("CLAUDE.md", b"# A\n")
