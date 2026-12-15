"""Git: mirror, snapshot at HEAD and commit walk (design 10.3 "File / git", 10.4).

A memory is one section of a Markdown memory file (`memvoy.git.split_sections`), with the same native id
(`path#slug`), content hash and globs as `memvoy-hook`, so connector and hook observations of a section
join. Only the default branch is followed (the remote's HEAD).

Config: `url` (remote URL, scp form, `file://` URL or absolute local path; also the source of `store.ref`,
like the hook's origin remote), `mirror_dir` (path of this connector's bare mirror on the data volume,
created on first use), optional `store_ref` (MEMVOY_STORE_REF syntax; a `files=<ref>` pair or one ref)
and optional `fetch_timeout_s` (default 25, under the host's 30 s call timeout). `ro_credentials` is
empty for a local path, or holds `ssh_key_file` (a read-only deploy key) and optionally
`known_hosts_file`; without it the first host key is accepted and kept in the mirror (trust on first use).

`start_cursor()` and `changes()` fetch the remote HEAD into the mirror (`refs/memvoy/head`); the other
calls read the mirror. The cursor is the last processed commit SHA ("" for an empty repository).
`changes()` walks new commits oldest first in topological order and diffs each changed memory file's
sections against the commit's parent: `version.observed` for a new or changed section
(native_version_ref = commit SHA, store_ts = commit time, store_author = keyed hash of the author email,
run = the `Memvoy-Run` trailer) and `record.absent` for a removed one. A merge is compared with what this
call last sent for the section, else with every parent (a section the parents disagree on is sent again
with the merge SHA), so the last event of a section matches the head whatever the walk order. A walk of
more than `MAX_COMMITS` commits is paged with the cursor `<base>..<target>@<last processed SHA>`: the
last SHA alone would not do, as `last..head` brings back side-branch commits already walked. A memory
file over 4 MiB or not UTF-8 is skipped, as the hook does. Force pushes and heading renames are F
(#37b): until then a cursor that is no longer an ancestor is walked like any other, and one missing
from the mirror raises `GitError`.

The initial fetch must finish within `fetch_timeout_s`; a larger repository needs its mirror seeded
beforehand (`git clone --bare`, then the first fetch adds `refs/memvoy/head`). Git's own error output is
never read: it may contain the URL. Errors carry a fixed message.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from memvoy import _storeref
from memvoy._context import OPAQUE_ID
from memvoy._errors import NotUtf8Error
from memvoy.git import Section, split_sections
from memvoy.git._hook import MAX_FILE, is_memory_path

from . import register
from .contract import Capabilities, ChangeBatch, Connector, Observation, Record, ScopeInfo
from .emitter import Builder

HEAD_REF = "refs/memvoy/head"
TRAILER = "Memvoy-Run"
MAX_COMMITS = 100  # commits walked per changes() call; more=True when there are more
FETCH_TIMEOUT_S = 25
GIT_TIMEOUT_S = 10  # local mirror reads
_SHA = r"[0-9a-f]{40}|[0-9a-f]{64}"
SHA = re.compile(_SHA)
PAGED = re.compile(rf"({_SHA})?\.\.({_SHA})@({_SHA})")  # a walk in progress: base..target@last
KEYED_HASH = re.compile(r"k[1-9][0-9]{0,3}:[A-Za-z0-9_-]{43}")  # defs.json keyed_hash
_FIELD, _RECORD = "\x1f", "\x1e"
_LOG_FORMAT = _FIELD.join(["%H", "%P", "%cI", "%ae", f"%(trailers:key={TRAILER},valueonly,unfold)"]) + _RECORD


class GitError(Exception):
    """A git command failed. The message is fixed: git's output may contain the URL."""


class GitTimeout(GitError):
    """A git command ran out of time and was stopped."""


@dataclass(frozen=True)
class Commit:
    sha: str
    parents: tuple[str, ...]
    time: str
    author: str
    run: str | None  # the Memvoy-Run trailer, when exactly one well-formed value is present


Sections = dict[str, Section]  # native id -> section, in file order


def run_ref(values: Sequence[str]) -> str | None:
    """The run ref of a commit's Memvoy-Run trailers: what the hook writes (an opaque framework id or
    its keyed hash), when there is exactly one. Anything else (hand-written, possibly an email or a
    name) is not sent: never a wrong exact link."""
    values = [v.strip() for v in values if v.strip()]
    if len(values) != 1:
        return None
    value = values[0]
    return value if OPAQUE_ID.fullmatch(value) or KEYED_HASH.fullmatch(value) else None


@register
class GitConnector(Connector):
    name = "git"
    kind = "git"
    credentials_read = "read-only deploy key (SSH) or a local path"
    limits = {"poll_interval_s": 60}

    def make_builder(self) -> Builder:
        raw = self.config.get("store_ref")
        override = None
        if raw is not None:
            override = _storeref.parse_override(raw) if isinstance(raw, str) else None
            if override is None:
                raise ValueError("store_ref is not a valid store ref override")
        ref = _storeref.store_ref("git", {"url": self.config.get("url")}, self.hasher, override)
        return Builder(self.hasher, "git", ref)

    def capabilities(self) -> Capabilities:
        return Capabilities(
            history="full",
            change_detection="git",
            read_events=False,
            history_purge=False,
            native_versions=True,
            restore=False,
            erase=False,
            multi_get=False,
        )

    # ---- git -----------------------------------------------------------------------------------

    def _url(self) -> str:
        url = self.config.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("config needs a url")
        return url

    def _mirror(self) -> str:
        path = self.config.get("mirror_dir")
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("config needs mirror_dir, an absolute path")
        return path

    def _env(self) -> dict[str, str]:
        """A clean environment: no user or system git config, no prompts, the deploy key if any."""
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": self._mirror(),  # ssh reads ~/.ssh: keep it to the mirror, not the host's home
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        key = self._credentials.get("ssh_key_file")
        if key:
            known = self._credentials.get("known_hosts_file")
            checking = "yes" if known else "accept-new"
            known = known or os.path.join(self._mirror(), "known_hosts")
            env["GIT_SSH_COMMAND"] = (
                f"ssh -i {shlex.quote(key)} -o IdentitiesOnly=yes -o BatchMode=yes "
                f"-o UserKnownHostsFile={shlex.quote(known)} -o StrictHostKeyChecking={checking}"
            )
        return env

    def _git(self, *args: str, stdin: bytes | None = None, timeout: float = GIT_TIMEOUT_S) -> bytes:
        proc = subprocess.Popen(
            ["git", "-C", self._mirror(), *args],
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=self._env(),
        )
        try:
            out, _ = proc.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.terminate()  # SIGTERM: git removes its lock files, so the next fetch is not blocked
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            raise GitTimeout("git timed out") from None
        if proc.returncode != 0:
            raise GitError("git failed")
        return out

    def _init(self) -> None:
        mirror = self._mirror()
        if not os.path.isfile(os.path.join(mirror, "HEAD")):
            os.makedirs(mirror, mode=0o700, exist_ok=True)
            self._git("init", "--quiet", "--bare")

    def _head(self) -> str | None:
        """The mirror's copy of the default branch, None before the first fetch or for an empty repo."""
        self._init()
        try:
            out = self._git("rev-parse", "--verify", "--quiet", f"{HEAD_REF}^{{commit}}")
        except GitError:
            return None
        return out.decode("ascii").strip()

    def _fetch(self) -> str | None:
        """Fetch the remote's HEAD into the mirror; its SHA, or None when the repository is empty."""
        url, timeout = self._url(), self.config.get("fetch_timeout_s", FETCH_TIMEOUT_S)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 3600:
            raise ValueError("fetch_timeout_s must be a number of seconds up to 3600")
        self._init()
        args = ("--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules")
        try:
            self._git("fetch", *args, "--", url, f"+HEAD:{HEAD_REF}", timeout=timeout)
        except GitTimeout:
            raise
        except GitError:
            if self._git("ls-remote", "--", url, timeout=timeout).strip():
                raise  # the remote has refs, so the fetch itself failed
            return None
        return self._head()

    def _local_head(self) -> str | None:
        return self._head() or self._fetch()

    def _blobs(self, specs: Sequence[str]) -> dict[str, bytes | None]:
        """Contents of `<commit>:<path>` specs: bytes, None when unreadable (over MAX_FILE, not a file);
        missing specs are left out."""
        if not specs:
            return {}
        lines = self._git(
            "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)", stdin=_lines(specs)
        ).split(b"\n")
        out: dict[str, bytes | None] = {}
        wanted: dict[str, list[str]] = {}
        for spec, line in zip(specs, lines, strict=False):
            if line.endswith(b" missing"):
                continue
            oid, kind, size = line.decode("ascii").split(" ")
            if kind == "blob" and int(size) <= MAX_FILE:
                wanted.setdefault(oid, []).append(spec)
            else:
                out[spec] = None
        if wanted:
            data = self._git("cat-file", "--batch", stdin=_lines(list(wanted)))
            pos = 0
            for _ in wanted:
                end = data.index(b"\n", pos)
                oid, _kind, size = data[pos:end].decode("ascii").split(" ")
                pos = end + 1 + int(size)
                for spec in wanted[oid]:
                    out[spec] = data[end + 1 : pos]
                pos += 1  # the newline after each object
        return out

    def _read(self, commit: str, paths: Sequence[str]) -> dict[str, Sections | None]:
        """Sections of each path at `commit`: {} when the file is absent there, None when unreadable."""
        paths = [p for p in paths if "\n" not in p]
        blobs = self._blobs([f"{commit}:{p}" for p in paths])
        out: dict[str, Sections | None] = {}
        for path in paths:
            spec = f"{commit}:{path}"
            data = blobs.get(spec)
            if spec not in blobs:
                out[path] = {}
                continue
            try:
                sections = split_sections(path, data) if data is not None else None
            except NotUtf8Error:
                sections = None
            if sections is not None:
                self.throttle(len(sections))
            out[path] = {s.native_id: s for s in sections} if sections is not None else None
        return out

    def _memory_paths(self, commit: str) -> list[str]:
        out = self._git("ls-tree", "-r", "-z", "--name-only", commit)
        return [p for p in _names(out) if is_memory_path(p)]

    def _changed_paths(self, commit: Commit) -> list[str]:
        if not commit.parents:
            return self._memory_paths(commit.sha)
        paths: set[str] = set()
        for parent in commit.parents:
            out = self._git("diff-tree", "-r", "-z", "--no-renames", "--name-only", parent, commit.sha)
            paths.update(p for p in _names(out) if is_memory_path(p))
        return sorted(paths)

    def _commits(self, head: str, cursor: str) -> list[Commit]:
        """Commits after `cursor` up to `head`, parents before children."""
        revs = [head, f"^{cursor}"] if cursor else [head]
        out = self._git("log", "--topo-order", "--reverse", f"--format={_LOG_FORMAT}", *revs, "--")
        commits = []
        for entry in out.decode("utf-8", "replace").split(_RECORD):
            entry = entry.strip("\n")
            if not entry:
                continue
            sha, parents, time, author, trailers = entry.split(_FIELD, 4)
            commits.append(Commit(sha, tuple(parents.split()), time, author, run_ref(trailers.split("\n"))))
        return commits

    # ---- observations --------------------------------------------------------------------------

    def _version(self, section: Section, commit: Commit | None, ref: str, mode: str) -> Observation:
        record = Record(
            section.native_id,
            section.text,
            ref,
            commit.time if commit else None,
            commit.author if commit else None,
        )
        run = {"ref": commit.run, "link_source": "framework"} if commit and commit.run else None
        return self.builder.version_observed(
            record,
            observation="poll" if mode == "poll" else "snapshot",
            precision="exact" if commit else "coarse",  # a snapshot skips the history before it
            history="full",
            run=run,
        )

    def _walk(self, commits: Sequence[Commit]) -> list[Observation]:
        out: list[Observation] = []
        emitted: dict[str, dict[str, str | None]] = {}  # path -> native id -> last hash sent (None: absent)
        for commit in commits:
            paths = self._changed_paths(commit)
            if not paths:
                continue
            now = self._read(commit.sha, paths)
            parents = [self._read(parent, paths) for parent in commit.parents]
            merge = len(commit.parents) > 1
            for path in paths:
                current = now[path]
                if current is None:
                    continue  # unreadable at this commit: skipped, like the hook
                hashes = {nid: self.hasher.content(s.text) for nid, s in current.items()}
                before = [self._hashes(p.get(path)) for p in parents]
                last = emitted.setdefault(path, {})
                for nid in dict.fromkeys([*hashes, *(n for b in before for n in b)]):
                    new = hashes.get(nid)
                    # A commit's own change is against its parent; a merge's against the last event sent
                    # for the section, else against each parent.
                    olds = [last[nid]] if merge and nid in last else [b.get(nid) for b in before] or [None]
                    if new is not None and any(old != new for old in olds):
                        out.append(self._version(current[nid], commit, commit.sha, "poll"))
                        last[nid] = new
                    elif new is None and any(old is not None for old in olds):
                        out.append(self.builder.record_absent(nid, observation="poll", store_ts=commit.time))
                        last[nid] = None
        return out

    def _hashes(self, sections: Sections | None) -> dict[str, str]:
        return {nid: self.hasher.content(s.text) for nid, s in (sections or {}).items()}

    # ---- contract ------------------------------------------------------------------------------

    def discover(self) -> list[ScopeInfo]:
        """One scope per memory file at the mirror's HEAD."""
        head = self._local_head()
        return [ScopeInfo({"path": p}) for p in self._memory_paths(head)] if head else []

    def snapshot(self, scope: ScopeInfo) -> Iterator[Observation]:
        """Every section of the scope's file at the mirror's HEAD (native_version_ref = HEAD)."""
        head = self._local_head()
        path = scope.native.get("path")
        if head is None or not isinstance(path, str) or not is_memory_path(path):
            return
        sections = self._read(head, [path]).get(path) or {}
        for section in sections.values():
            yield self._version(section, None, head, "snapshot")

    def start_cursor(self) -> str:
        return self._fetch() or ""

    def changes(self, cursor: str | None) -> ChangeBatch:
        """Commits after `cursor` (None or "": the whole history), oldest first. A paged walk keeps its
        target and fetches again only once it is done."""
        base, target, last = _parse_cursor(cursor)
        if target is None:
            head = self._fetch()
            if head is None or head == base:
                return ChangeBatch([], head or base)
            target = head
        commits = self._commits(target, base)
        start = next((i + 1 for i, c in enumerate(commits) if c.sha == last), 0)
        page = commits[start : start + MAX_COMMITS]
        observations = self._walk(page)
        if start + MAX_COMMITS < len(commits):
            return ChangeBatch(observations, f"{base}..{target}@{page[-1].sha}", [], True)
        return ChangeBatch(observations, target, [], last is not None)  # a finished page: fetch at once

    def get(self, native_id: str) -> Record | None:
        head = self._local_head()
        return self._section(head, native_id) if head else None

    def get_version(self, native_id: str, ref: str) -> Record | None:
        """The section as it was at commit `ref` (design 10.3: `git show <sha>:<path>`)."""
        return self._section(ref, native_id) if isinstance(ref, str) and SHA.fullmatch(ref) else None

    def _section(self, commit: str, native_id: str) -> Record | None:
        path, sep, _ = native_id.partition("#")
        if not sep or not is_memory_path(path):
            return None
        try:
            section = (self._read(commit, [path]).get(path) or {}).get(native_id)
        except GitError:
            return None  # e.g. a ref that is not in the mirror
        return Record(native_id, section.text, commit) if section else None


def _parse_cursor(cursor: str | None) -> tuple[str, str | None, str | None]:
    """(base, target, last) of a cursor; target and last are None unless a paged walk is in progress."""
    if cursor is None or cursor == "" or SHA.fullmatch(cursor):
        return cursor or "", None, None
    m = PAGED.fullmatch(cursor) if isinstance(cursor, str) else None
    if m is None:
        raise ValueError("not a git cursor")
    return m.group(1) or "", m.group(2), m.group(3)


def _lines(items: Sequence[str]) -> bytes:
    return "".join(f"{item}\n" for item in items).encode("utf-8", "surrogateescape")


def _names(out: bytes) -> list[str]:
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]
