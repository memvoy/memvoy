"""memvoy-hook for Claude Code auto memory (task 298a7ee0): what changed, who wrote it, what was loaded.

One memory = one section of a file in the auto-memory directory (see _auto_memory); native id =
"<path relative to that directory>#<slug>", split like every memory file (memvoy.git.split_sections).

A local state file per memory directory, `<spill dir>/auto-memory/<dir key>.json` (0600), keeps each
section's last seen hash and the account that wrote it in a Claude session:

    {"v": 1, "files": {rel: {native id: {"h": content hash, "w": account | null}}}, "updated": t}

It is per directory, not per session, because the point is a second account reading what the first
wrote: both accounts sign in as the same OS user, so they share it. A section changed while no
Claude session ran (seen at the next session start) has writer null: not known.

The wire shape (store kind, the account's scope key) waits on asks e8578aae and 8a579bb2: this
module computes the changes and the loaded sections; _hook turns them into events.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from .._keys import Hasher
from . import _auto_memory
from ._hook import MAX_FILE, locked_session, section_hashes

MAX_FILES = 1000  # memory files scanned per session start
MAX_DEPTH = 4  # topic files may sit in subdirectories

Hashes = dict[str, tuple[str, str]]  # native id -> (content hash, text), in file order


@dataclass
class Change:
    """One section's change. `before` None: new; `after` None: gone. `writer`: the account that made
    it in a session, None when it was made outside one (or the login has no account)."""

    native_id: str
    before: str | None
    after: str | None
    text: str | None
    writer: str | None


@dataclass
class Scan:
    files: dict[str, Hashes] = field(default_factory=dict)
    unread: set[str] = field(default_factory=set)  # files over MAX_FILE or not UTF-8: state kept
    skipped: int = 0  # files past MAX_FILES


def state_file(spill_dir: str, memory: str) -> str:
    key = hashlib.sha256(os.fsencode(os.path.realpath(memory))).hexdigest()[:32]
    return os.path.join(spill_dir, "auto-memory", key + ".json")


def relative(memory: str, path: str) -> str | None:
    """`path` relative to the memory directory (POSIX), when it is a memory file there: a .md file,
    no component starting with "." (Claude Code skips those), within MAX_DEPTH."""
    rel = os.path.relpath(os.path.realpath(path), os.path.realpath(memory))
    if rel.startswith(os.pardir) or os.path.isabs(rel) or not rel.endswith(".md"):
        return None
    parts = rel.split(os.sep)
    if len(parts) > MAX_DEPTH or any(p.startswith(".") for p in parts):
        return None
    return "/".join(parts)


def _read(path: str) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        data = f.read(MAX_FILE + 1)
    return data if len(data) <= MAX_FILE else None


def scan(hasher: Hasher, memory: str) -> Scan:
    """Every memory file's sections, files in sorted path order. Symlinks are not followed."""
    out = Scan()
    found: list[str] = []
    root = os.path.realpath(memory)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = os.path.relpath(dirpath, root).count(os.sep) + (dirpath != root)
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and depth + 1 < MAX_DEPTH)
        for name in filenames:
            if name.endswith(".md") and not name.startswith("."):
                found.append(os.path.join(dirpath, name))
    for path in sorted(found):
        rel = relative(root, path)
        if rel is None or os.path.islink(path):
            continue
        if len(out.files) >= MAX_FILES:
            out.unread.add(rel)
            out.skipped += 1
            continue
        hashes = section_hashes(hasher, rel, _read(path))
        if hashes is None:
            out.unread.add(rel)
        else:
            out.files[rel] = hashes
    return out


def _cached(files: Mapping[str, object], rel: str) -> dict[str, dict[str, object]]:
    entry = files.get(rel)
    if not isinstance(entry, dict):
        return {}
    return {
        k: v
        for k, v in entry.items()
        if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("h"), str)
    }


def diff(cached: Mapping[str, dict[str, object]], after: Hashes, writer: str | None) -> list[Change]:
    """Changes from the cached sections of one file to `after`, in file order, then the gone ones."""
    out = [
        Change(nid, cached[nid]["h"] if nid in cached else None, h, text, writer)  # type: ignore[arg-type]
        for nid, (h, text) in after.items()
        if nid not in cached or cached[nid]["h"] != h
    ]
    out += [Change(nid, entry["h"], None, None, writer) for nid, entry in cached.items() if nid not in after]  # type: ignore[arg-type]
    return out


def _store(files: dict[str, object], rel: str, after: Hashes, changes: list[Change]) -> None:
    cached = _cached(files, rel)
    changed = {c.native_id: c.writer for c in changes}
    if not after:
        files.pop(rel, None)
        return
    files[rel] = {
        nid: {"h": h, "w": changed[nid] if nid in changed else cached.get(nid, {}).get("w")}
        for nid, (h, _) in after.items()
    }


def session_start(spill_dir: str, memory: str, now: float, current: Scan) -> list[Change]:
    """Sections changed since the last view (offline edits: writer None), with the state updated to
    `current`. A first run records the directory as it is and reports nothing (no baseline). A file
    that could not be read this time (too big, not UTF-8) keeps its cached sections: not gone."""
    with locked_session(state_file(spill_dir, memory)) as (state, _):
        files = state["files"]
        assert isinstance(files, dict)
        first = "updated" not in state
        changes: list[Change] = []
        for rel, after in current.files.items():
            found = [] if first else diff(_cached(files, rel), after, None)
            changes += found
            _store(files, rel, after, found)
        for rel in [r for r in files if r not in current.files and r not in current.unread]:
            changes += [] if first else diff(_cached(files, rel), {}, None)
            files.pop(rel, None)
        state["updated"] = now
    return changes


def edit(
    spill_dir: str, memory: str, rel: str, after: Hashes, writer: str | None, now: float
) -> list[Change]:
    """A Write or Edit by Claude on one memory file: its changed sections, by `writer`. "before" is
    the state's last view of the file (a change made outside Claude since then is attributed to this
    edit, as with the repository hook)."""
    with locked_session(state_file(spill_dir, memory)) as (state, _):
        files = state["files"]
        assert isinstance(files, dict)
        changes = diff(_cached(files, rel), after, writer)
        _store(files, rel, after, changes)
        state["updated"] = now
    return changes


def writers(spill_dir: str, memory: str) -> dict[str, str | None]:
    """native id -> the account that last wrote it in a session (None: not known)."""
    with locked_session(state_file(spill_dir, memory)) as (state, _):
        files = state["files"]
        assert isinstance(files, dict)
        return {nid: e.get("w") if isinstance(e.get("w"), str) else None  # type: ignore[misc]
                for rel in files for nid, e in _cached(files, rel).items()}  # fmt: skip


def loaded(hasher: Hasher, data: bytes | None) -> Hashes:
    """The MEMORY.md sections Claude Code puts in context at session start: those that begin within
    its loaded part (trimmed, 200 lines, 25,000 characters). Hashes are of the whole section."""
    whole = section_hashes(hasher, _auto_memory.INDEX, data)
    if not whole or data is None:
        return {}
    text = data.decode("utf-8").lstrip("\ufeff").replace("\r\n", "\n")
    lead = len(text) - len(text.lstrip())
    prefix = text[: lead + len(_auto_memory.loaded_index(text))]
    head = section_hashes(hasher, _auto_memory.INDEX, prefix.encode("utf-8")) or {}
    return {nid: whole[nid] for nid in head if nid in whole}
