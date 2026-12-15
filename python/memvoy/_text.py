"""Sentence splitting and normalization for fingerprints (design 9.4, PC-15), pinned to Unicode 15.1.0.

The exact rules are in memvoy testdata/vectors/README.md. Character classes are explicit (never a regex
`\\s` or `\\d`). NFKC comes from unicodedata2 15.1.0 and case folding from the vendored Unicode 15.1.0
table (statuses C and F), so every Python version produces the same bytes.
"""

from __future__ import annotations

import re
import unicodedata
from importlib import resources

import unicodedata2  # type: ignore[import-not-found]  # no type stubs published

UNICODE_VERSION = "15.1.0"
MIN_CHARS = 12
MAX_SENTENCES = 256

_WS = "[\t\n\x0b\x0c\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]"
_LINE_BREAK = re.compile("[\n\r\u2028\u2029]")  # after "\r\n" -> "\n"
_BULLET = re.compile(_WS + "*(?:[-*+\u2022\u2023\u25e6\u25aa\xb7]|[0-9]{1,3}[.)])" + _WS + "+")
_SENTENCE_END = re.compile("[.!?\u3002\uff01\uff1f]" + _WS + "+")
_WS_RUN = re.compile(_WS + "+")
# Characters str.split() treats as whitespace but Unicode White_Space does not (bidi B/S controls).
# Otherwise str.split() splits on exactly White_Space, which no Unicode version since 6.3 has changed.
_ASCII_NOT_WS = re.compile("[\x1c-\x1f]")
_STRIP = " \"'\u201c\u201d\u2018\u2019\u201e\xab\xbb\u2039\u203a()[]{}<>.,;:!?\u3002"

# str.casefold() equals the vendored 15.1.0 table on interpreters whose Unicode is 15.0 or 15.1 (15.1 added
# no case mappings; checked over every code point in tests). Elsewhere the table is used.
UNICODE_OK = unicodedata2.unidata_version == UNICODE_VERSION  # else the SDK disables itself (_config)
_NATIVE_CASEFOLD = unicodedata.unidata_version in ("15.0.0", "15.1.0")
_casefold_table: dict[int, str] | None = None


class UnicodeVersionError(RuntimeError):
    """The installed unicodedata2 is not Unicode 15.1.0."""


def _load_casefold() -> dict[int, str]:
    if not UNICODE_OK:
        raise UnicodeVersionError("unicodedata2 must be Unicode 15.1.0")
    text = resources.files("memvoy").joinpath("_unicode/casefold-15.1.0.txt").read_text(encoding="utf-8")
    table: dict[int, str] = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            cp, to = line.split("; ")
            table[int(cp, 16)] = "".join(chr(int(x, 16)) for x in to.split())
    return table


def casefold_table() -> dict[int, str]:
    """The vendored table, loaded once (about 1,500 entries)."""
    global _casefold_table
    if _casefold_table is None:
        _casefold_table = _load_casefold()
    return _casefold_table


def split(text: str) -> list[str]:
    """Lines, minus one leading bullet each, then split after . ! ? (or CJK forms) before whitespace."""
    pieces: list[str] = []
    for line in _LINE_BREAK.split(text.replace("\r\n", "\n")):
        m = _BULLET.match(line)
        start = m.end() if m else 0
        for end in _SENTENCE_END.finditer(line, start):
            pieces.append(line[start : end.start() + 1])  # keep the punctuation, drop the whitespace
            start = end.end()
        pieces.append(line[start:])
    return pieces


def casefold(s: str) -> str:
    """Unicode 15.1.0 full case folding (statuses C and F), independent of the interpreter."""
    return s.casefold() if _NATIVE_CASEFOLD else s.translate(casefold_table())


def normalize(piece: str) -> str:
    """NFKC, full case folding (not re-normalized), whitespace runs to one space, strip edge punctuation."""
    if piece.isascii():
        s = piece.lower()  # same result, faster: NFKC is the identity on ASCII and folding is A-Z -> a-z
    else:
        s = casefold(unicodedata2.normalize("NFKC", piece))
    if _ASCII_NOT_WS.search(s) is None:
        return " ".join(s.split()).strip(_STRIP)
    return _WS_RUN.sub(" ", s).strip(_STRIP)


def sentences(text: str) -> list[str]:
    """Normalized pieces with at least MIN_CHARS code points, in order, before de-duplication."""
    return [n for n in (normalize(p) for p in split(text)) if len(n) >= MIN_CHARS]
