"""File and git memory (`memvoy[git]`, design 9.3): the section splitter and the git `store.ref`.

The `memvoy-hook` CLI and the git connector must split files identically, so both use this module;
golden vectors in testdata/vectors/sections pin it (rules: testdata/vectors/README.md "Sections").

    memory = one section of a Markdown memory file; native id = "<repo-relative path>#<slug>"

A section is an ATX heading line (`#` to `######`, outside fenced code) through the line before the
next heading of any level. Text before the first heading is the preamble, slug "". Slugs follow
GitHub's anchors for ASCII headings; a repeated slug gets -1, -2, ...
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import unicodedata2  # type: ignore[import-not-found]  # no type stubs published

from .._errors import NotUtf8Error
from .._keys import Hasher
from .._storeref import GIT_COLLECTION, store_ref
from .._text import UNICODE_OK, UnicodeVersionError

__all__ = ["GIT_COLLECTION", "Section", "split_sections", "repo_store_ref"]

_FENCE_OPEN = re.compile(r" {0,3}(`{3,}|~{3,})(.*)", re.S)
_HEADING = re.compile(r" {0,3}(#{1,6})(?:[ \t]+(.*)|)", re.S)
_CLOSING = re.compile(r"(?:^|[ \t]+)#+\Z")
_UPPER_ASCII = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_TRAILING = " \t\n"


@dataclass(frozen=True)
class Section:
    """One section. `text` is the section as it is hashed: LF line endings, trailing spaces, tabs
    and newlines removed. `level` is 1-6, or 0 for the preamble."""

    native_id: str
    slug: str
    level: int
    text: str


def _heading(line: str) -> tuple[int, str] | None:
    """(level, heading text) for an ATX heading line, else None."""
    m = _HEADING.fullmatch(line)
    if m is None:
        return None
    content = (m.group(2) or "").strip(" \t")
    closing = _CLOSING.search(content)
    if closing is not None:
        content = content[: closing.start()].rstrip(" \t")
    return len(m.group(1)), content


def slug(heading: str) -> str:
    """GitHub-style anchor text: ASCII A-Z lowercased, spaces to "-", letters, marks, numbers, "-"
    and "_" kept, every other character dropped (Unicode 15.1.0 categories)."""
    out = []
    for ch in heading.translate(_UPPER_ASCII):
        if ch == " ":
            out.append("-")
        elif ch in "-_" or unicodedata2.category(ch)[0] in "LMN":
            out.append(ch)
    return "".join(out)


def split_sections(path: str, data: bytes) -> list[Section]:
    """Sections of one memory file, in file order. `path` is the repo-relative POSIX path.
    Raises NotUtf8Error when `data` is not UTF-8 (then the file is skipped, not emptied), and
    UnicodeVersionError when unicodedata2 is not Unicode 15.1.0 (slugs would not match the vectors)."""
    if not UNICODE_OK:
        raise UnicodeVersionError("unicodedata2 must be Unicode 15.1.0")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error("memory file is not UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.replace("\r\n", "\n").split("\n")

    starts: list[tuple[int, int, str]] = []  # (line index, level, slug base)
    fence: tuple[str, int] | None = None  # (fence character, opening length)
    for i, line in enumerate(lines):
        if fence is not None:
            char, length = fence
            stripped = line.lstrip(" ")
            run = len(stripped) - len(stripped.lstrip(char))
            if len(line) - len(stripped) <= 3 and run >= length and not stripped[run:].strip(" \t"):
                fence = None
            continue
        m = _FENCE_OPEN.fullmatch(line)
        if m is not None and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence = (m.group(1)[0], len(m.group(1)))
            continue
        heading = _heading(line)
        if heading is not None:
            starts.append((i, heading[0], slug(heading[1])))

    used = {""}  # the preamble's slug is reserved even when the file has no preamble
    counts: dict[str, int] = {}
    out: list[Section] = []
    preamble = "\n".join(lines[: starts[0][0] if starts else len(lines)]).rstrip(_TRAILING)
    if preamble:
        out.append(Section(path + "#", "", 0, preamble))
    for n, (i, level, base) in enumerate(starts):
        name = base
        while name in used:
            counts[base] = counts.get(base, 0) + 1
            name = f"{base}-{counts[base]}"
        used.add(name)
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        out.append(Section(f"{path}#{name}", name, level, "\n".join(lines[i:end]).rstrip(_TRAILING)))
    return out


def repo_store_ref(origin_url: str | None, hasher: Hasher, override: str | None = None) -> str:
    """`store.ref` of a repository: "git:" + host hash of the normalized origin remote + ":" + native
    hash of "files". The URL's user and password never reach the ref, an error or a log line.
    `override` is an already validated ref (it replaces the computed one)."""
    if override is not None:
        return override
    return store_ref("git", {"url": origin_url, "collection_name": GIT_COLLECTION}, hasher)
