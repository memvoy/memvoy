"""memvoy-hook for Claude Code auto memory (task 298a7ee0): what changed, who wrote it, what was loaded.

One memory = one section of a file in the auto-memory directory (see _auto_memory); native id =
"<path relative to that directory>#<slug>", split like every memory file (memvoy.git.split_sections).

A local state file per memory directory, `<spill dir>/auto-memory/<dir key>.json` (0600), keeps each
section's last seen hash and the account that wrote it in a Claude session:

    {"v": 1, "files": {rel: {native id: {"h": content hash, "w": account | null}}}, "updated": t}

It is per directory, not per session, because the point is a second account reading what the first
wrote: both accounts sign in as the same OS user, so they share it. A section changed while no
Claude session ran (seen at the next session start) has writer null: not known.

Ownership (ask 8a579bb2 A, DECISIONS 2026-12-30): the Claude account's internal id (accountUuid, never
the email) is the memory's user_id, sent as a native {v, h} pair like a Mem0 user_id: plain inside the
customer's Memvoy, hashed in the ledger. A session's edits are scoped to its account, and so are its
loads, so the built-in owner rule (with its first_owners relabel protection) flags another account's
read of a section. A hook cannot hide what Claude Code already loaded: every verdict is recorded as
detect (alert only). An API-key login has no account: its writes and loads carry no user_id (owner
unknown), and its loads get no owner verdict, as a Mem0 read with no user filter.

The store is kind `claude_memory` (ask e8578aae A): this machine and directory (`store`). memvoy-hook
calls `on_session_start` and `on_post_tool_use` next to the repository's own handling. An edit made
while no session ran is not sent (an SDK producer cannot send version.observed): it shows as a load of
a version no write produced, and its sections' writer becomes unknown. A Read with offset or limit
counts as a load of the whole file.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field

from .. import _access, _detect, _events, _producer, _storeref
from .._config import Settings
from .._keys import Hasher
from . import _auto_memory
from ._hook import DEFAULT_AGENT, EDIT_TOOLS, MAX_FILE, MAX_ITEMS, SKIPPED, locked_session, section_hashes

logger = logging.getLogger(__name__)
READ_TOOL = "Read"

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


def session_start(
    spill_dir: str, memory: str, now: float, current: Scan, baseline: str | None = None
) -> list[Change]:
    """Sections changed since the last view (offline edits: writer None), with the state updated to
    `current`. A first run records the directory as it is, each section with writer `baseline` (see
    `preinstall_owner`), and reports nothing. A file that could not be read this time (too big, not
    UTF-8) keeps its cached sections: not gone."""
    with locked_session(state_file(spill_dir, memory)) as (state, _):
        files = state["files"]
        assert isinstance(files, dict)
        first = "updated" not in state
        changes: list[Change] = []
        for rel, after in current.files.items():
            if first:
                _store(files, rel, after, [Change(n, None, h, None, baseline) for n, (h, _) in after.items()])
                continue
            found = diff(_cached(files, rel), after, None)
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


# ---- ownership and events (ask 8a579bb2 A) ------------------------------------------------------


def scope(hasher: Hasher, account: str | None) -> dict[str, dict[str, str]]:
    """An auto-memory event's scope: {"user_id": the account} (none for an API-key login)."""
    return _events.scope(hasher, {"user_id": account}) if account is not None else {}


def _scan(text: str, categories: tuple[str, ...]) -> tuple[dict[str, str], bool]:
    """A section's category scan (its first 64 KB, as a Mem0 read's): (found, complete). A detector
    error is an incomplete scan (fail closed: scan_incomplete for credential, payment_card, gov_id)."""
    try:
        found = _detect.detect(text, categories, _access.READ_SCAN_MAX_CHARS)
    except Exception:  # noqa: BLE001 - a detector bug must not open the guard
        return {}, False
    return found, len(text) <= _access.READ_SCAN_MAX_CHARS


def verdicts(
    index: _access.Index,
    hasher: Hasher,
    reader: str | None,
    sections: Hashes,
    writer_of: Mapping[str, str | None],
) -> dict[str, _access.Verdict]:
    """The access verdict on each loaded section read by `reader`'s session: the owner rule (the
    section's writer is another account, its first owner per the server's first_owners is, or its
    writer is not known: fail closed), the rules that need no text, and the category rules on the
    section's text (scanned here, as a Mem0 read's results). All recorded as detect: the hook cannot
    drop a section Claude Code has loaded.

    A category rule exempts the section's writer. Here that is the account that wrote it (`writer_of`,
    this directory's state), not the server's writer agent: every account writes as the same agent, so
    the server's would exempt another account's section too. Cause `rule` when the writer is another
    account, `unknown_owner` when not known."""
    ids = list(sections)
    results = [_access.Result(hasher.native(nid), writer_of.get(nid)) for nid in ids]
    categories = index.scanned(True) + index.scanned(False)
    out: dict[str, _access.Verdict] = {}
    for nid, verdict in zip(ids, index.check(reader, results, hasher.native), strict=True):
        found = [verdict] if verdict is not None else []
        writer = writer_of.get(nid)
        if categories and not (reader is not None and writer == reader):
            hits, complete = _scan(sections[nid][1], categories)
            cause = "rule" if writer is not None else "unknown_owner"
            for v in index.category_verdicts(None, categories, hits, complete, lambda _: False):
                found.append(v if v.cause == "scan_incomplete" else _access.Verdict(v.rule_id, v.mode, cause))
        if found:
            best = min(found, key=_access.order)
            out[nid] = _access.Verdict(best.rule_id, "detect", best.cause)
    return out


def read_event(
    hasher: Hasher,
    store: Mapping[str, str],
    loaded_sections: Hashes,
    reader: str | None,
    found: Mapping[str, _access.Verdict],
) -> dict[str, object]:
    """memory.read op=file_load for the sections Claude Code loaded, scoped to the reading account."""
    results: list[dict[str, object]] = []
    for nid, (content_hash, _) in loaded_sections.items():
        pair = _events.native(hasher, nid)
        if pair is None or len(results) >= MAX_ITEMS:
            continue
        result: dict[str, object] = {
            "native_id": pair,
            "content_hash": content_hash,
            "rank": len(results) + 1,
        }
        if nid in found:
            result["blocked"] = found[nid].wire()
        results.append(result)
    return {
        "kind": "memory.read",
        "store": dict(store),
        "scope": scope(hasher, reader),
        "op": "file_load",
        "reader": "agent",
        "results": results,
    }


def write_event(
    hasher: Hasher, store: Mapping[str, str], changes: list[Change], writer: str | None
) -> dict[str, object] | None:
    """memory.write op=file_edit for one edit's changed sections, scoped to the writing account; None
    when nothing changed. ADD and UPDATE carry the new hash and fingerprints, DELETE none."""
    outputs: list[dict[str, object]] = []
    for c in changes:
        pair = _events.native(hasher, c.native_id)
        if pair is None:
            continue
        if c.after is None:
            outputs.append({"native_id": pair, "event": "DELETE"})
            continue
        out: dict[str, object] = {
            "native_id": pair,
            "event": "ADD" if c.before is None else "UPDATE",
            "content_hash": c.after,
        }
        fps = hasher.fingerprints(c.text) if c.text is not None else None
        if fps:
            out["fps"] = fps
        outputs.append(out)
    if not outputs:
        return None
    return {
        "kind": "memory.write",
        "store": dict(store),
        "op": "file_edit",
        "scope": scope(hasher, writer),
        "outputs": outputs[:MAX_ITEMS],
        "status": "ok",
    }


# ---- memvoy-hook commands (ask e8578aae A: store kind claude_memory) -----------------------------


def preinstall_owner(account: str | None) -> str | None:
    """The writer recorded for sections already there when the hook first sees the directory. None:
    not known, so another account's read of them fails closed (owner / unknown_owner). The one place
    to change if ask f8f0ef1e picks another rule (attributing them to the first account seen is not
    an option to ship)."""
    return None


def locate(payload: Mapping[str, object], env: Mapping[str, str]) -> str | None:
    """The session's auto-memory directory (symlinks resolved), or None: auto memory off, no such
    directory yet, or a layout that no longer matches the pinned one (logged, nothing sent)."""
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return None
    root = _auto_memory.git_root(cwd)
    if not _auto_memory.enabled(env, root or cwd):
        return None
    memory = os.path.realpath(_auto_memory.memory_dir(env, cwd, root))
    transcript = payload.get("transcript_path")
    try:
        _auto_memory.check_layout(memory, transcript if isinstance(transcript, str) else None)
    except _auto_memory.LayoutError:
        logger.warning("memvoy-hook: Claude Code auto memory is not where expected; not recorded")
        return None
    return memory if os.path.isdir(memory) else None


_HEX = frozenset("0123456789abcdef")
_warned_machine = False


def _new_machine_id(path: str) -> None:
    """Make the id file unless it exists: written to a temp file and hard-linked into place (atomic,
    never replaces), or, on a filesystem without hard links, created in place with O_EXCL and one
    write (a reader in that instant sees it empty and gets None for that one call)."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    line = (secrets.token_hex(16) + "\n").encode("ascii")
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)
        return
    except FileExistsError:
        return
    except OSError:
        pass  # no hard links here
    finally:
        os.unlink(tmp)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def machine_id(spill_dir: str) -> str | None:
    """This install's id: 32 random lowercase hex digits in `<spill dir>/auto-memory/machine` (0600),
    made on first use. It names the machine in the store ref instead of the hostname, which can change
    with the network (macOS) or repeat across machines. A lost spill directory starts a new store; the
    state file is lost with it, so the next session start is a baseline either way. None if it cannot
    be read or made; a malformed file is left alone (deleting it makes a new id, so a new store) and
    named in one warning per process."""
    global _warned_machine
    path = os.path.join(spill_dir, "auto-memory", "machine")
    for _ in range(2):
        data = _read(path)
        if data == b"":
            return None  # being made (the O_EXCL fallback)
        if data is not None:
            text = data.decode("ascii", "replace").strip()
            if len(text) == 32 and _HEX.issuperset(text):
                return text
            if not _warned_machine:
                _warned_machine = True
                logger.warning(
                    "memvoy-hook: %s is not a Memvoy install id; delete it to make a new one", path
                )
            return None
        try:
            _new_machine_id(path)
        except OSError:
            return None
    return None


_warned_store = False


def store(settings: Settings, hasher: Hasher, memory: str) -> dict[str, str] | None:
    """{"kind": "claude_memory", "ref"}: this install and directory (`memory=<ref>` in MEMVOY_STORE_REF
    overrides it; a single ref is the agent's vector store's). None, with one warning per process, when
    the ref would be `unparsed` (no install id, a path in no known form) and no override names it: such
    directories would all share one ref, merging their memories, so nothing is sent for them."""
    global _warned_store
    pairs = settings.store_ref.by_collection if settings.store_ref is not None else {}
    override = _storeref.StoreRefOverride(by_collection=pairs)
    config = {"machine": machine_id(settings.spill_dir), "path": memory}
    if override.get(_storeref.CLAUDE_MEMORY_COLLECTION) is None:
        if _storeref.endpoint(_storeref.CLAUDE_MEMORY, config) == _storeref.UNPARSED:
            if not _warned_store:
                _warned_store = True
                logger.warning(
                    "memvoy-hook: Claude Code auto memory store not recognised; not recorded"
                    " (MEMVOY_STORE_REF memory=<ref> names it)"
                )
            return None
    ref = _storeref.store_ref(_storeref.CLAUDE_MEMORY, config, hasher, override)
    return {"kind": _storeref.CLAUDE_MEMORY, "ref": ref}


def _emit(
    settings: Settings, payload: Mapping[str, object], event: dict[str, object] | None, skipped: bool = False
) -> None:
    """Queue `event` (None: only the run.start; `skipped`: it says this process records none of the
    session's auto memory, memory_skipped claude_memory `unparsed_store_ref`)."""
    agent, ref = None if settings.agent else DEFAULT_AGENT, str(payload["session_id"])
    if event is None:
        reason = [(_storeref.CLAUDE_MEMORY, SKIPPED)] if skipped else []
        _events.start_run(
            settings, call_agent=agent, framework_ref=ref, framework="claude_code", memory_skipped=reason
        )
    else:
        _events.emit(settings, event, call_agent=agent, framework_ref=ref, framework="claude_code")


def _index(settings: Settings, hasher: Hasher) -> _access.Index:
    producer = _producer.get(settings)
    access = producer.access if producer is not None else None
    return access.index if access is not None else _access.Index(None, hasher.kid, settings.access_enforce)


def _load(
    settings: Settings,
    hasher: Hasher,
    payload: Mapping[str, object],
    memory: str,
    where: Mapping[str, str],
    sections: Hashes,
) -> None:
    if not sections:
        return
    reader = _auto_memory.account(os.environ)
    found = verdicts(_index(settings, hasher), hasher, reader, sections, writers(settings.spill_dir, memory))
    _emit(settings, payload, read_event(hasher, where, sections, reader, found))


def on_session_start(settings: Settings, hasher: Hasher, payload: dict[str, object]) -> None:
    """SessionStart: refresh the state (edits made outside a session become writer unknown), then one
    memory.read op=file_load of the MEMORY.md sections Claude Code loads, scoped to the account."""
    memory = locate(payload, os.environ)
    if memory is None:
        return
    where = store(settings, hasher, memory)
    if where is None:
        _emit(settings, payload, None, skipped=True)
        return
    account = _auto_memory.account(os.environ)
    _emit(settings, payload, None)  # run.start, also outside a git repository
    current = scan(hasher, memory)
    session_start(settings.spill_dir, memory, time.time(), current, preinstall_owner(account))
    index_text = _read(os.path.join(memory, _auto_memory.INDEX))
    _load(settings, hasher, payload, memory, where, loaded(hasher, index_text))


def on_post_tool_use(settings: Settings, hasher: Hasher, payload: dict[str, object]) -> None:
    """PostToolUse: an Edit, Write or MultiEdit of a memory file is one memory.write op=file_edit by the
    session's account; a Read of one is a memory.read op=file_load of all its sections."""
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if tool not in EDIT_TOOLS and tool != READ_TOOL or not isinstance(tool_input, dict):
        return
    path = tool_input.get("file_path")
    if not isinstance(path, str) or not os.path.isabs(path):
        return
    memory = locate(payload, os.environ)
    rel = relative(memory, path) if memory is not None else None
    if memory is None or rel is None:
        return
    where = store(settings, hasher, memory)
    if where is None:
        _emit(settings, payload, None, skipped=True)
        return
    if tool == READ_TOOL:
        _load(settings, hasher, payload, memory, where, section_hashes(hasher, rel, _read(path)) or {})
        return
    after = section_hashes(hasher, rel, _read(path)) if os.path.exists(path) else {}
    if after is None:
        return
    account = _auto_memory.account(os.environ)
    changes = edit(settings.spill_dir, memory, rel, after, account, time.time())
    event = write_event(hasher, where, changes, account)
    if event is not None:
        _emit(settings, payload, event)
