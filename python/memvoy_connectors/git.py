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
case-folded whole so every capitalisation of an address hashes alike, run = the `Memvoy-Run` trailer) and
`record.absent` for a removed one. A merge is compared with what this call last sent for the section,
else with every parent (a section the parents disagree on is sent again with the merge SHA), so the
last event of a section matches the head whatever the walk order. A walk of
more than `MAX_COMMITS` commits is paged with the cursor `<base>..<target>@<last processed SHA>`: the
last SHA alone would not do, as `last..head` brings back side-branch commits already walked. A memory
file over 4 MiB or not UTF-8, a path that is not UTF-8, and a section whose native id is over 1,024
characters are skipped, as the hook skips them.

Commit structure comes only from `git rev-list --parents` (object names, each checked); a commit's time,
author email and trailers are read one commit at a time, as values, so no message or email content can
become structure or a git argument. Revisions follow `--end-of-options`.

A cursor that is not an ancestor of the new head (a force push, another default branch) is diffed tree
to tree: changed sections are sent with the new head's SHA and sections only the dropped history had are
sent absent. The mirror never prunes (gc.auto 0), so the old commit stays readable; a cursor whose commit
is missing anyway raises `CursorLost`, a `contract.CursorInvalid` (the host re-snapshots). The rewrite's
versions carry no author or run and are `coarse`: the new head did not necessarily make them. The batch
also carries `gap(history_rewritten)`, from which the control plane raises a `force_push` finding.

A heading renamed in a (non-merge) commit with its body unchanged is sent as the new section's
version.observed with `supersedes` = the old native id (design 11.2), followed by the old id's
record.absent. Only an unambiguous match counts: a non-empty body that exactly one removed and exactly
one added section of the same file have.

Needs git >= 2.30 (`rev-parse --end-of-options`).

Limits: every page lists the whole remaining range with rev-list (object names only), and a commit's
memory files are read into memory together (up to 4 MiB each). A backlog of hundreds of thousands of
commits should be started from a fresh snapshot rather than walked.

The initial fetch must finish within `fetch_timeout_s`; a larger repository needs its mirror seeded
beforehand (`git clone --bare`, then the first fetch adds `refs/memvoy/head`). Git's own error output is
never read: it may contain the URL. Errors carry a fixed message.
"""

from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from memvoy import _storeref
from memvoy._context import OPAQUE_ID
from memvoy._errors import HashInputError, NotUtf8Error
from memvoy.git import Section, split_sections
from memvoy.git._hook import MAX_FILE, is_memory_path

from . import register
from .contract import Capabilities, ChangeBatch, Connector, CursorInvalid, Observation, Record, ScopeInfo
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
# One commit's metadata, NUL-separated. Only the commit time is structure-checked; email and trailers
# are values (hashed, or kept only when run_ref accepts them), never parsed for structure or argv.
_META_FORMAT = f"%ct%x00%ae%x00%(trailers:key={TRAILER},valueonly,unfold)"
_DIGITS = re.compile(r"[0-9]{1,12}")
EOO = "--end-of-options"  # git >= 2.24: nothing after it is read as an option
ALLOWED_PROTOCOLS = "file:git:ssh:http:https"


class GitError(Exception):
    """A git command failed. The message is fixed: git's output may contain the URL."""


class GitTimeout(GitError):
    """A git command ran out of time and was stopped."""


class CursorLost(GitError, CursorInvalid):
    """The cursor's commit is not in the mirror (pruned, or state restored from elsewhere): the host
    should take a fresh snapshot."""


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
            "GIT_DIR": self._mirror(),  # never an enclosing repository, even with a damaged mirror
            "GIT_ALLOW_PROTOCOL": ALLOWED_PROTOCOLS,  # no remote helpers such as fd:: or ext::
        }
        key = self._credentials.get("ssh_key_file")
        if key:
            known = self._credentials.get("known_hosts_file")
            checking = "yes" if known else "accept-new"
            known = known or os.path.join(self._mirror(), "known_hosts")
            env["GIT_SSH_COMMAND"] = (
                f"ssh -i {shlex.quote(key)} -o IdentitiesOnly=yes -o BatchMode=yes "
                f"-o UserKnownHostsFile={shlex.quote(known)} -o StrictHostKeyChecking={checking} "
                "-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2"
            )
        return env

    def _git(self, *args: str, stdin: bytes | None = None, timeout: float = GIT_TIMEOUT_S) -> bytes:
        proc = subprocess.Popen(
            ["git", "-C", self._mirror(), *args],
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=self._env(),
            start_new_session=True,  # git, and the ssh it starts, are stopped as one group
        )
        try:
            out, _ = proc.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            _signal_group(proc, signal.SIGTERM)  # git removes its lock files, so the next fetch works
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                _signal_group(proc, signal.SIGKILL)
                proc.communicate()
            raise GitTimeout("git timed out") from None
        if proc.returncode != 0:
            raise GitError("git failed")
        return out

    _ready = False

    def _init(self) -> None:
        if self._ready:
            return
        mirror = self._mirror()
        if not os.path.isfile(os.path.join(mirror, "HEAD")):
            os.makedirs(mirror, mode=0o700, exist_ok=True)
            self._git("init", "--quiet", "--bare")
        # Never prune: a cursor's commit stays readable after a force push (also in a seeded mirror).
        self._git("config", "gc.auto", "0")
        self._git("config", "gc.pruneExpire", "never")
        self._ready = True

    def _head(self) -> str | None:
        """The mirror's copy of the default branch, None before the first fetch or for an empty repo."""
        self._init()
        try:
            out = self._git("rev-parse", "--verify", "--quiet", EOO, f"{HEAD_REF}^{{commit}}")
        except GitError:
            return None
        return _sha(out.decode("ascii").strip())

    def _fetch(self) -> str | None:
        """Fetch the remote's HEAD into the mirror; its SHA, or None when the repository is empty."""
        url, timeout = self._url(), self.config.get("fetch_timeout_s", FETCH_TIMEOUT_S)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 3600:
            raise ValueError("fetch_timeout_s must be a number of seconds up to 3600")
        self._init()
        args = ("--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules")
        deadline = time.monotonic() + timeout
        try:
            self._git("fetch", *args, "--", url, f"+HEAD:{HEAD_REF}", timeout=timeout)
        except GitTimeout:
            raise
        except GitError:
            left = deadline - time.monotonic()
            if self._head() is not None or left < 1:
                raise  # a repository seen before does not turn empty; and no time for a second call
            if self._git("ls-remote", "--", url, timeout=left).strip():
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
                sections = [s for s in sections if self._buildable(s.native_id)]
            out[path] = {s.native_id: s for s in sections} if sections is not None else None
        return out

    def _buildable(self, native_id: str) -> bool:
        """False for an id the wire cannot carry (over 1,024 characters): that section is skipped, as
        the hook skips it, instead of failing every retry."""
        try:
            self.builder.native(native_id)
        except (ValueError, HashInputError):
            return False
        return True

    def _memory_paths(self, commit: str) -> list[str]:
        out = self._git("ls-tree", "-r", "-z", "--name-only", EOO, commit)
        return [p for p in _names(out) if is_memory_path(p)]

    def _changed_paths(self, sha: str, parents: tuple[str, ...]) -> list[str]:
        if not parents:
            return self._memory_paths(sha)
        paths: set[str] = set()
        for parent in parents:
            paths.update(self._diff_paths(parent, sha))
        return sorted(paths)

    def _diff_paths(self, old: str, new: str) -> list[str]:
        out = self._git("diff-tree", "-r", "-z", "--no-renames", "--name-only", EOO, old, new)
        return [p for p in _names(out) if is_memory_path(p)]

    def _graph(self, head: str, cursor: str) -> list[tuple[str, tuple[str, ...]]]:
        """(sha, parents) of the commits after `cursor` up to `head`, parents before children. The
        structure comes from rev-list, which prints only object names; each one is checked."""
        revs = [head, f"^{cursor}"] if cursor else [head]
        out = self._git("rev-list", "--topo-order", "--reverse", "--parents", EOO, *revs)
        graph = []
        for line in out.decode("ascii", "replace").splitlines():
            shas = line.split(" ")
            graph.append((_sha(shas[0]), tuple(_sha(p) for p in shas[1:])))
        return graph

    def _commit(self, sha: str, parents: tuple[str, ...]) -> Commit:
        out = self._git("log", "-1", "--no-walk", f"--format={_META_FORMAT}", EOO, sha)
        stamp, author, trailers = (out.decode("utf-8", "replace").split("\0", 2) + ["", ""])[:3]
        stamp = stamp.strip()
        try:
            when = (
                datetime.fromtimestamp(int(stamp), timezone.utc).isoformat()
                if _DIGITS.fullmatch(stamp)
                else ""
            )
        except (ValueError, OverflowError, OSError):
            when = ""  # past year 9999 (git accepts it): store_ts null, not a poll that fails forever
        return Commit(sha, parents, when, author, run_ref(trailers.split("\n")))

    def _is_ancestor(self, old: str, new: str) -> bool:
        try:
            self._git("merge-base", "--is-ancestor", EOO, old, new)
        except GitTimeout:
            raise
        except GitError:
            return False
        return True

    # ---- observations --------------------------------------------------------------------------

    def _version(
        self,
        section: Section,
        commit: Commit | None,
        ref: str,
        mode: str,
        exact: bool = True,
        supersedes: str | None = None,
    ) -> Observation:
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
            precision="exact" if commit and exact else "coarse",  # a snapshot skips earlier history
            history="full",
            run=run,
            supersedes=supersedes,
        )

    def _walk(self, graph: Sequence[tuple[str, tuple[str, ...]]]) -> list[Observation]:
        out: list[Observation] = []
        emitted: dict[str, dict[str, str | None]] = {}  # path -> native id -> last hash sent (None: absent)
        for sha, parent_shas in graph:
            paths = self._changed_paths(sha, parent_shas)
            if not paths:
                continue
            commit = self._commit(sha, parent_shas)  # metadata only for commits that touch memory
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
                # A heading renamed in this commit, body unchanged (not across a merge: which parent?)
                renamed = {} if merge or not parents else _renames(parents[0].get(path) or {}, current)
                for nid in dict.fromkeys([*hashes, *(n for b in before for n in b)]):
                    new = hashes.get(nid)
                    # A commit's own change is against its parent; a merge's against the last event sent
                    # for the section, else against each parent.
                    olds = [last[nid]] if merge and nid in last else [b.get(nid) for b in before] or [None]
                    if new is not None and any(old != new for old in olds):
                        replaced = renamed.get(nid)
                        out.append(
                            self._version(current[nid], commit, commit.sha, "poll", supersedes=replaced)
                        )
                        last[nid] = new
                    elif new is None and any(old is not None for old in olds):
                        out.append(self.builder.record_absent(nid, observation="poll", store_ts=commit.time))
                        last[nid] = None
        return out

    def _rewritten(self, base: str, target: str) -> list[Observation]:
        """The cursor is not an ancestor of the new head (a force push, or another default branch): the
        sections are diffed tree to tree, so a section only the dropped history had is sent absent.
        Only native_version_ref and store_ts are the new head's (no author, no run, `coarse`)."""
        head = self._commit(target, ())
        commit = Commit(target, (), head.time, "", None)  # no author or run: never a wrong exact link
        paths = self._diff_paths(base, target)
        old, new = self._read(base, paths), self._read(target, paths)
        out: list[Observation] = []
        for path in paths:
            current = new[path]
            if current is None:
                continue
            before = self._hashes(old.get(path))
            for nid, section in current.items():
                if before.get(nid) != self.hasher.content(section.text):
                    out.append(self._version(section, commit, target, "poll", exact=False))
            for nid in before:
                if nid not in current:
                    out.append(self.builder.record_absent(nid, observation="poll", store_ts=commit.time))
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
            if base:
                try:
                    self._git("cat-file", "-e", EOO, f"{base}^{{commit}}")
                except GitTimeout:
                    raise
                except GitError:
                    raise CursorLost("the cursor commit is not in the mirror") from None
                if not self._is_ancestor(base, target):
                    gap = self.builder.gap("history_rewritten")  # the control plane raises force_push
                    return ChangeBatch(self._rewritten(base, target), target, [gap])
        graph = self._graph(target, base)
        start = next((i + 1 for i, (sha, _) in enumerate(graph) if sha == last), 0)
        page = graph[start : start + MAX_COMMITS]
        observations = self._walk(page)
        if start + MAX_COMMITS < len(graph):
            return ChangeBatch(observations, f"{base}..{target}@{page[-1][0]}", [], True)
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


def _body(section: Section) -> str:
    """A section's text below its heading line ("" for the preamble or a heading alone)."""
    if section.level == 0:
        return ""
    return section.text.partition("\n")[2]


def _renames(old: Sections, new: Sections) -> dict[str, str]:
    """{new native id: old native id} for headings renamed with an identical, non-empty body: the old
    section is gone, the new one is new, and no other gone or new section of the file has that body."""
    gone: dict[str, list[str]] = {}
    for nid, section in old.items():
        if nid not in new and _body(section):
            gone.setdefault(_body(section), []).append(nid)
    added: dict[str, list[str]] = {}
    for nid, section in new.items():
        if nid not in old and _body(section):
            added.setdefault(_body(section), []).append(nid)
    return {a[0]: gone[b][0] for b, a in added.items() if len(a) == 1 and len(gone.get(b, [])) == 1}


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
    """Paths from -z output; a path that is not UTF-8 is left out (the hook never reports one)."""
    names = []
    for raw in out.split(b"\0"):
        try:
            names.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return [n for n in names if n]


def _sha(value: str) -> str:
    """An object name from git output, checked: anything else (never expected) stops the call."""
    if not SHA.fullmatch(value):
        raise GitError("unexpected git output")
    return value


def _signal_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass
