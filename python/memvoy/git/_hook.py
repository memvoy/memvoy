"""`memvoy-hook`: Claude Code hooks for file memory (design 9.3, issue #31).

    memvoy-hook session-start   # SessionStart: one memory.read op=file_load per file Claude Code loads
    memvoy-hook post-tool-use   # PostToolUse on Edit|Write|MultiEdit: memory.write op=file_edit;
                                #   on Read of an auto-memory file: memory.read op=file_load
    memvoy-hook commit-msg F    # git commit-msg hook: adds "Memvoy-Run: <run ref>" to message file F
    memvoy-hook flush           # replays spill files left by earlier hook runs for up to 10 s

Each run is a short producer: capture, send for up to 0.3 s, spill the rest for the next process.
A hook never breaks the session: it prints nothing (SessionStart stdout would enter Claude's
context), always exits 0, and logs nothing unless MEMVOY_HOOK_DEBUG=1 (then to stderr).

Install (`pip install memvoy[git]`, then the project's `.claude/settings.json`):

    {"hooks": {
      "SessionStart": [{"hooks": [{"type": "command", "command": "memvoy-hook session-start"}]}],
      "PostToolUse": [{"matcher": "Edit|Write|MultiEdit|Read",
                       "hooks": [{"type": "command", "command": "memvoy-hook post-tool-use"}]}],
      "Stop": [{"hooks": [{"type": "command", "command": "memvoy-hook flush", "async": true}]}]}}

flush runs in the background (`async`): SessionEnd hooks share a 1.5 s budget, too short for it. It
also suits a cron job. The MEMVOY_* variables belong in the settings' "env" block, so git commands run
by Claude Code see them too.

commit-msg links a commit Claude Code makes to the session's run (C24). Install it per repository:

    cat > .git/hooks/commit-msg <<'EOF'
    #!/bin/sh
    memvoy-hook commit-msg "$1" || true
    exit 0
    EOF
    chmod +x .git/hooks/commit-msg

It adds a trailer only when CLAUDECODE=1 (set in Claude Code's Bash tool, and in some IDE
terminals) and the session is known exactly: CLAUDE_CODE_SESSION_ID names it and its session file
for this repository was updated within 12 h, or, without that variable (older Claude Code), exactly
one session file of the repository was. Otherwise there is no trailer: never a wrong exact link. A
Memvoy-Run trailer already in the message (an amend) is replaced. An empty message stays empty, so
git still aborts the commit. It never blocks a commit: no output, exit 0, git calls of up to 2 s.

The store is the repository: `git:` + the origin remote's host hash + `files` (memvoy.git). Set
MEMVOY_STORE_REF=files=<ref> when a connector sees the repository under another URL; a single ref
without `files=` is left to the agent's vector store. Without an origin, the
endpoint is this install's id and the repository's common git dir (worktrees share it). A store ref
that is `unparsed` (an origin outside the documented forms, or no origin and no install id) sends no
memory events without that override: such repositories would share one ref.

Per repository and session, a local file `<spill dir>/hook-sessions/<repo key>/<session>.json`
(0600) keeps the section hashes the session has seen: an edit's "before" (no new wire field). Session
start removes that repository's session files not updated for 30 days. Outside a git repository the
hook does nothing.

session-start reports only the files Claude Code loads at launch (see _claude_md): CLAUDE.md,
.claude/CLAUDE.md, rules without `paths`, CLAUDE.local.md, AGENTS.md as the "Project instructions"
setting decides, and their `@path` imports. Files loaded later in the session (subdirectory
CLAUDE.md, path-scoped rules) are not reported.

Claude Code's auto memory (MEMORY.md and topic files under ~/.claude/projects/<project>/memory/, outside
the repository; see _auto_memory and _auto_hook) is its own store, kind `claude_memory`, recorded with
the Claude account as user_id: session start loads MEMORY.md's first 200 lines, a Read of a topic file
loads it, and an edit is a file_edit. This works outside a git repository too.

Limits: PostToolUse carries no pre-image, so an edit's "before" is the session's last view of the file
(else HEAD). A human edit between two tool calls is attributed to the agent's next edit; a PreToolUse
snapshot would close that gap. Worst case a run takes 3 git calls of up to 2 s each plus the 0.3 s
send, well inside the hook timeout.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import IO

from .. import _config, _context, _events, _producer, _storeref
from .._config import Settings
from .._errors import NotUtf8Error
from .._keys import Hasher
from . import _claude_md, split_sections

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows: edits are not serialized
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

SEND_BUDGET_S = 0.3  # design 9.3: synchronous send, else spill
FLUSH_BUDGET_S = 10.0  # memvoy-hook flush: orphan replay
RUN_WINDOW_S = 12 * 3600  # commit-msg: a session file updated this recently is an active session
TRAILER = "Memvoy-Run"
_LOCK_TRIES = 20  # commit-msg waits up to ~0.2 s for a hook holding a session file
_SCISSORS = re.compile(r"^\S -{24} >8 -{24}$", re.M)  # git commit -v: the diff below is not message
GIT_TIMEOUT_S = 2.0
MAX_STDIN = 32 << 20  # a Write payload carries the whole file
MAX_FILE = 4 << 20  # larger memory files are skipped
MAX_ITEMS = 1000  # results / outputs per event (schema maxItems)
DEFAULT_AGENT = "claude-code"
EDIT_TOOLS = frozenset({"Edit", "Write", "MultiEdit"})
SESSION_TTL_S = 30 * 86400  # session files idle this long are removed at session start
MAX_PRUNE = 1000  # session files examined per session start
_GLOB_NAMES = frozenset({"CLAUDE.md", "AGENTS.md", "MEMORY.md"})
_SAFE_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


# --- repository ----------------------------------------------------------------------------------


def _git(cwd: str, *args: str, stdin: bytes | None = None) -> bytes | None:
    try:
        done = subprocess.run(
            ["git", "-C", cwd, *args],
            input=stdin if stdin is not None else b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def repo_root(path: str) -> str | None:
    out = _git(path, "rev-parse", "--show-toplevel")
    if not out:
        return None
    return os.path.realpath(os.fsdecode(out.rstrip(b"\n")))


def common_dir(root: str) -> str | None:
    """The repository's common git dir (symlinks resolved): one for all its worktrees. Without
    --path-format (git 2.31+) git may print it relative to `root`, so it is joined to `root`."""
    out = _git(root, "rev-parse", "--git-common-dir")
    return os.path.realpath(os.path.join(root, os.fsdecode(out.rstrip(b"\n")))) if out else None


def origin_url(root: str) -> str | None:
    """The origin remote as configured; only ever hashed (never logged, raised or stored)."""
    out = _git(root, "config", "--get", "remote.origin.url")
    return out.rstrip(b"\n").decode("utf-8", "surrogateescape") if out else None


def is_memory_path(rel: str) -> bool:
    """The git connector's default globs: **/CLAUDE.md, **/AGENTS.md, **/MEMORY.md, .claude/**/*.md."""
    return rel.rsplit("/", 1)[-1] in _GLOB_NAMES or (rel.startswith(".claude/") and rel.endswith(".md"))


def relative(root: str, path: str) -> str | None:
    """Repo-relative POSIX path of `path`, or None when it lies outside the repository."""
    rel = os.path.relpath(os.path.realpath(path), root)
    if rel == os.curdir or rel == os.pardir or rel.startswith(os.pardir + os.sep) or os.path.isabs(rel):
        return None
    return rel.replace(os.sep, "/")


def loaded_files(root: str, cwd: str) -> list[str]:
    """Files Claude Code loads at start, repo-relative, in load order (see _claude_md)."""
    return _claude_md.launch_files(root, cwd, _read)


def _read(path: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
    except OSError:
        return None
    return data if len(data) <= MAX_FILE else None


# --- sections and events -------------------------------------------------------------------------


def section_hashes(hasher: Hasher, rel: str, data: bytes | None) -> dict[str, tuple[str, str]] | None:
    """{native id: (content hash, text)} in file order; None when the file cannot be split."""
    if data is None:
        return None
    try:
        sections = split_sections(rel, data)
    except NotUtf8Error:
        return None
    return {s.native_id: (hasher.content(s.text), s.text) for s in sections}


def _native_pair(hasher: Hasher, native_id: str) -> dict[str, str] | None:
    return _events.native(hasher, native_id)


def file_load_event(
    hasher: Hasher, store: dict[str, str], hashes: dict[str, tuple[str, str]]
) -> dict[str, object]:
    results: list[dict[str, object]] = []
    for nid, (content_hash, _) in hashes.items():
        pair = _native_pair(hasher, nid)
        if pair is not None and len(results) < MAX_ITEMS:
            results.append({"native_id": pair, "content_hash": content_hash, "rank": len(results) + 1})
    return {
        "kind": "memory.read",
        "store": store,
        "scope": {},
        "op": "file_load",
        "reader": "agent",
        "results": results,
    }


def file_edit_outputs(
    hasher: Hasher, before: dict[str, str], after: dict[str, tuple[str, str]]
) -> list[dict[str, object]]:
    """One output per changed section: ADD and UPDATE with the new hash, DELETE without one."""
    outputs: list[dict[str, object]] = []
    for nid, (content_hash, text) in after.items():
        if before.get(nid) == content_hash:
            continue
        pair = _native_pair(hasher, nid)
        if pair is None:
            continue
        out: dict[str, object] = {
            "native_id": pair,
            "event": "UPDATE" if nid in before else "ADD",
            "content_hash": content_hash,
        }
        fps = hasher.fingerprints(text)
        if fps:
            out["fps"] = fps
        outputs.append(out)
    for nid in before:
        if nid not in after:
            pair = _native_pair(hasher, nid)
            if pair is not None:
                outputs.append({"native_id": pair, "event": "DELETE"})
    return outputs[:MAX_ITEMS]


# --- session file --------------------------------------------------------------------------------


def session_dir(settings: Settings, root: str) -> str:
    repo_key = hashlib.sha256(os.fsencode(root)).hexdigest()[:32]
    return os.path.join(settings.spill_dir, "hook-sessions", repo_key)


def session_file(settings: Settings, root: str, session_id: str) -> str:
    name = (
        session_id
        if _SAFE_NAME.fullmatch(session_id)
        else hashlib.sha256(session_id.encode()).hexdigest()[:32]
    )
    return os.path.join(session_dir(settings, root), name + ".json")


@contextmanager
def locked_session(path: str) -> Iterator[tuple[dict[str, object], IO[str]]]:
    """The session file's state, locked against concurrent hooks (parallel tool calls); written
    back when the block ends."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as f:
        if fcntl is not None:
            fcntl.flock(f, fcntl.LOCK_EX)
        try:
            state = json.loads(f.read() or "{}")
        except ValueError:  # a torn write: start over
            state = {}
        if not isinstance(state, dict) or state.get("v") != 1 or not isinstance(state.get("files"), dict):
            state = {"v": 1, "files": {}}
        yield state, f
        f.seek(0)
        f.truncate()
        f.write(json.dumps(state, separators=(",", ":")))
        f.flush()


def prune_sessions(directory: str, keep: str, now: float) -> None:
    """Best effort: remove session files not updated for SESSION_TTL_S. A file another hook holds
    locked is skipped; one it opened before the unlink keeps only that run's (stale) write."""
    try:
        names = sorted(os.listdir(directory))[:MAX_PRUNE]
    except OSError:
        return
    for name in names:
        path = os.path.join(directory, name)
        if not name.endswith(".json") or path == keep:
            continue
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            continue
        with os.fdopen(fd, "rb") as f:
            try:
                if fcntl is not None:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue  # in use by another hook
            try:
                state = json.loads(f.read(MAX_FILE))
            except (OSError, ValueError):
                state = None
            updated = state.get("updated") if isinstance(state, dict) else None
            if not isinstance(updated, (int, float)) or isinstance(updated, bool):
                try:
                    updated = os.fstat(fd).st_mtime  # torn or foreign file: its last write
                except OSError:
                    continue
            if now - updated > SESSION_TTL_S:
                try:
                    os.unlink(path)
                except OSError:
                    pass


# --- commands ------------------------------------------------------------------------------------


_warned_store = False
SKIPPED = "unparsed_store_ref"  # run.start memory_skipped reason


def _unparsed(config: Mapping[str, str | None]) -> bool:
    """Whether the store ref would be `unparsed`: an origin outside the documented forms and no install
    id (else the install's own store, `<install id>:path:<common git dir>`). Every such repository
    would share one ref, merging their files' sections, so its memory events are not sent unless
    MEMVOY_STORE_REF names it (`files=<ref>`): the run.start says so (`memory_skipped`), and one
    warning per process."""
    global _warned_store
    if _storeref.endpoint("git", config) != _storeref.UNPARSED:
        return False
    if not _warned_store:
        _warned_store = True
        logger.warning(
            "memvoy-hook: the repository's store is not recognised and there is no install id; memory"
            " files not recorded (MEMVOY_STORE_REF files=<ref> names it)"
        )
    return True


class _Context:
    def __init__(self, settings: Settings, hasher: Hasher, payload: dict[str, object], root: str) -> None:
        self.settings, self.hasher, self.root = settings, hasher, root
        self.session_id = str(payload["session_id"])
        # MEMVOY_STORE_REF applies only as a `files=<ref>` pair: a single ref is meant for the
        # agent's vector store and must not rename the repository.
        pairs = settings.store_ref.by_collection if settings.store_ref is not None else {}
        override = _storeref.StoreRefOverride(by_collection=pairs)
        from . import _auto_hook  # imports this module

        # The install id and common git dir name the store when the origin cannot: none, or one
        # outside the documented forms.
        config = {
            "url": origin_url(root),
            "machine": _auto_hook.machine_id(settings.spill_dir),
            "path": common_dir(root),
        }
        self.store: dict[str, str] | None = None  # None: memory events are not sent (see _unparsed)
        if override.get(_storeref.GIT_COLLECTION) is not None or not _unparsed(config):
            self.store = {"kind": "git", "ref": _storeref.store_ref("git", config, hasher, override)}

    def emit(self, event: dict[str, object] | None = None) -> None:
        """Queue `event` (None: only the session's run.start, sent once per process)."""
        # MEMVOY_AGENT names the agent (source "env"); else the hook itself says it is Claude Code, like a
        # store call's agent argument ("store_arg").
        agent, ref = None if self.settings.agent else DEFAULT_AGENT, self.session_id
        if event is None:
            skipped = [("git", SKIPPED)] if self.store is None else []
            _events.start_run(
                self.settings,
                call_agent=agent,
                framework_ref=ref,
                framework="claude_code",
                memory_skipped=skipped,
            )
        else:
            _events.emit(self.settings, event, call_agent=agent, framework_ref=ref, framework="claude_code")


def _each(
    settings: Settings, hasher: Hasher, payload: dict[str, object], *parts: Callable[..., None]
) -> None:
    """Run every part even if one fails (the repository's files and auto memory are independent)."""
    for part in parts:
        try:
            part(settings, hasher, payload)
        except Exception as exc:  # noqa: BLE001 - hook boundary, per part
            logger.debug("memvoy-hook: %s failed (%s)", part.__name__, _events.error_class(exc))


def session_start(settings: Settings, hasher: Hasher, payload: dict[str, object]) -> None:
    from . import _auto_hook  # imports this module

    _each(settings, hasher, payload, _repo_session_start, _auto_hook.on_session_start)


def post_tool_use(settings: Settings, hasher: Hasher, payload: dict[str, object]) -> None:
    from . import _auto_hook

    _each(settings, hasher, payload, _repo_post_tool_use, _auto_hook.on_post_tool_use)


def _repo_session_start(settings: Settings, hasher: Hasher, payload: dict[str, object]) -> None:
    cwd = payload.get("cwd")
    if not isinstance(cwd, str):
        return
    root = repo_root(cwd)
    if root is None:
        return
    ctx = _Context(settings, hasher, payload, root)
    ctx.emit()  # run.start even when no memory file is loaded (the commit trailer links to it)
    path = session_file(settings, root, ctx.session_id)
    prune_sessions(os.path.dirname(path), path, time.time())
    with locked_session(path) as (state, _):
        files = state["files"]
        assert isinstance(files, dict)  # a resumed session keeps what it saw
        for rel in loaded_files(root, cwd):
            hashes = section_hashes(hasher, rel, _read(os.path.join(root, rel)))
            if hashes is None:
                continue
            if ctx.store is not None:
                ctx.emit(file_load_event(hasher, ctx.store, hashes))
            files[rel] = {nid: h for nid, (h, _) in hashes.items()}
        state.update(session_id=ctx.session_id, updated=time.time())


def _repo_post_tool_use(settings: Settings, hasher: Hasher, payload: dict[str, object]) -> None:
    tool_input = payload.get("tool_input")
    if payload.get("tool_name") not in EDIT_TOOLS or not isinstance(tool_input, dict):
        return
    path = tool_input.get("file_path")
    if not isinstance(path, str) or not os.path.isabs(path):
        return
    root = repo_root(os.path.dirname(path))
    rel = None if root is None else relative(root, path)
    if root is None or rel is None or not is_memory_path(rel):
        return
    ctx = _Context(settings, hasher, payload, root)
    if ctx.store is None:
        ctx.emit()  # the run.start says this edit was not recorded (memory_skipped)
        return
    with locked_session(session_file(settings, root, ctx.session_id)) as (state, _):
        files = state["files"]
        assert isinstance(files, dict)
        after = section_hashes(hasher, rel, _read(os.path.join(root, rel))) if os.path.exists(path) else {}
        if after is None:
            return
        cached = files.get(rel)
        if isinstance(cached, dict):
            before = {k: v for k, v in cached.items() if isinstance(k, str) and isinstance(v, str)}
        else:  # not seen in this session: the committed version, else a new file
            head = section_hashes(hasher, rel, _git(root, "show", f"HEAD:{rel}"))
            before = {nid: h for nid, (h, _) in (head or {}).items()}
        outputs = file_edit_outputs(hasher, before, after)
        if outputs:
            ctx.emit(
                {
                    "kind": "memory.write",
                    "store": ctx.store,
                    "op": "file_edit",
                    "scope": {},
                    "outputs": outputs,
                    "status": "ok",
                }
            )
        files[rel] = {nid: h for nid, (h, _) in after.items()}
        state.update(session_id=ctx.session_id, updated=time.time())


COMMANDS = {"session-start": session_start, "post-tool-use": post_tool_use}


# --- commit-msg and flush ------------------------------------------------------------------------

_BUSY = object()


def _session_state(path: str) -> object:
    """A session file's state (dict) under a shared lock; _BUSY when a hook keeps it locked; None
    when it is missing or unreadable."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if fcntl is not None:
            for _ in range(_LOCK_TRIES):
                try:
                    fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                return _BUSY
        try:
            state = json.loads(f.read(MAX_FILE))
        except (OSError, ValueError):
            return None
    return state if isinstance(state, dict) else None


def _active_session(state: object, now: float) -> str | None:
    if not isinstance(state, dict):
        return None
    sid, updated = state.get("session_id"), state.get("updated")
    recent = (
        isinstance(updated, (int, float)) and not isinstance(updated, bool) and now - updated < RUN_WINDOW_S
    )
    return sid if recent and isinstance(sid, str) and sid else None


def commit_session(settings: Settings, root: str, env: dict[str, str], now: float) -> str | None:
    """The Claude Code session a commit belongs to, or None when it is not known exactly."""
    if env.get("CLAUDECODE") != "1":
        return None
    sid = env.get("CLAUDE_CODE_SESSION_ID")
    if sid:  # exact even with parallel sessions; no session file here: not a tracked session
        found = _active_session(_session_state(session_file(settings, root, sid)), now)
        return sid if found == sid else None
    directory = session_dir(settings, root)
    try:
        names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
    except OSError:
        return None
    if len(names) > MAX_PRUNE:
        return None
    active: set[str] = set()
    for name in names:
        path = os.path.join(directory, name)
        state = _session_state(path)
        if state is _BUSY:
            return None  # a hook is writing it: that session is active right now
        if state is None:  # torn or foreign: active if written recently, so the count is unknown
            try:
                if now - os.stat(path).st_mtime < RUN_WINDOW_S:
                    return None
            except OSError:
                pass
            continue
        found = _active_session(state, now)
        if found is not None:
            active.add(found)
    return active.pop() if len(active) == 1 else None


def _has_message(root: str, data: bytes) -> bool:
    """False for a message git would reject as empty (comments and blank lines only)."""
    text = data.decode("utf-8", "surrogateescape")
    scissors = _SCISSORS.search(text)
    if scissors is not None:
        text = text[: scissors.start()]
    out = _git(root, "stripspace", "--strip-comments", stdin=text.encode("utf-8", "surrogateescape"))
    return bool(out and out.strip())


def commit_msg(settings: Settings, hasher: Hasher, msg_file: str) -> None:
    root = repo_root(os.getcwd())
    if root is None:
        return
    sid = commit_session(settings, root, dict(os.environ), time.time())
    if sid is None:
        return
    path = os.path.abspath(msg_file)
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_STDIN + 1)
    except OSError:
        return
    if len(data) > MAX_STDIN or not _has_message(root, data):
        return  # an empty message stays empty, so git still aborts the commit
    ref = _context.framework_run_ref(hasher, sid)  # the run ref session-start emitted
    # --no-divider: by default a body line starting with "---" ends the message, so the trailer would
    # land mid-body where git log's %(trailers) never sees it. A `commit -v` scissors line still stops
    # the parse on its own, so the diff below it is left alone.
    _git(
        root,
        "interpret-trailers",
        "--in-place",
        "--no-divider",
        "--if-exists",
        "replace",
        "--trailer",
        f"{TRAILER}: {ref}",
        path,
    )


def flush(settings: Settings) -> None:
    producer = _producer.get(settings)
    if producer is not None:
        producer.replay_orphans(FLUSH_BUDGET_S)


def _payload(stream: IO[bytes]) -> dict[str, object] | None:
    raw = stream.read(MAX_STDIN + 1)
    if len(raw) > MAX_STDIN:
        return None
    try:
        payload = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    sid = payload.get("session_id")
    return payload if isinstance(sid, str) and 0 < len(sid) <= 256 else None


def _quiet() -> None:
    log = logging.getLogger("memvoy")
    if os.environ.get("MEMVOY_HOOK_DEBUG") == "1":
        log.addHandler(logging.StreamHandler(sys.stderr))
        log.setLevel(logging.DEBUG)
    else:
        log.addHandler(logging.NullHandler())
        log.propagate = False


def run(args: Sequence[str], stream: IO[bytes]) -> None:
    command = args[0] if args else ""
    fn = COMMANDS.get(command)
    settings = _config.current()
    if not settings.enabled or settings.hasher is None:
        return
    if command == "commit-msg":  # no producer: commit-msg sends nothing
        if len(args) == 2:
            commit_msg(settings, settings.hasher, args[1])
        return
    if command == "flush":
        try:
            flush(settings)
        finally:
            _producer.shutdown_all(SEND_BUDGET_S)
        return
    if fn is None:
        return
    payload = _payload(stream)
    if payload is None:
        return
    try:
        fn(settings, settings.hasher, payload)
    finally:
        _producer.shutdown_all(SEND_BUDGET_S)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point of `memvoy-hook`. Always 0: a hook must never block or fail the session."""
    _quiet()
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        run(args, sys.stdin.buffer)
    except Exception as exc:  # noqa: BLE001 - hook boundary: never fail the Claude Code session
        logger.debug("memvoy-hook: failed (%s)", _events.error_class(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
