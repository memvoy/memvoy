"""git connector (issue #58, design 10.3 "File / git", 10.4).

The contract tests fetch over `git://` from a local `git daemon` that does not enable receive-pack, so a
push with the connector's read-only access fails (criterion 11). Section ids and hashes are checked
against the shared vectors (testdata/vectors/sections) and against memvoy-hook's own functions.
"""

from __future__ import annotations

import base64
import contextlib
import itertools
import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from test_connectors_contract import check
from test_sdk_git import HASHER, SECTIONS

import memvoy_connectors
from memvoy import _context
from memvoy.git import repo_store_ref
from memvoy.git._hook import section_hashes
from memvoy_connectors import Connector, Observation, Throttle
from memvoy_connectors import git as gitc
from memvoy_connectors.testkit import CANARY, ConnectorContract, Harness, drain

EMAIL = "Dev.Person@example.com"
_names = itertools.count()


def git(repo: Path, *args: str, **env: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **env} if env else None,
    ).stdout


def new_repo(path: Path, origin: str | None = None) -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "user.email", EMAIL)
    git(path, "config", "user.name", "Dev Person")
    if origin is not None:
        git(path, "remote", "add", "origin", origin)
    return path


def commit(repo: Path, files: Mapping[str, str | bytes | None], message: str = "edit") -> str:
    for rel, content in files.items():
        target = repo / rel
        if content is None:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode())
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD").strip()


def connector(
    url: str, mirror: Path, throttle: Throttle | None = None, **config: object
) -> gitc.GitConnector:
    c = memvoy_connectors.load("git")({"url": url, "mirror_dir": str(mirror), **config}, {}, HASHER, throttle)
    assert isinstance(c, gitc.GitConnector)
    return c


def checked(observations: list[Observation]) -> list[Observation]:
    for o in observations:
        check(o.event, o.kind)
    return observations


def by_id(observations: list[Observation]) -> dict[str, list[Observation]]:
    out: dict[str, list[Observation]] = {}
    for o in observations:
        out.setdefault(str(o.native_value), []).append(o)
    return out


@pytest.fixture(scope="module")
def daemon(tmp_path_factory) -> Iterator[tuple[Path, str]]:
    """A git daemon serving a base directory, read-only (receive-pack is not enabled)."""
    base = tmp_path_factory.mktemp("daemon")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        ["git", "daemon", "--export-all", "--reuseaddr", "--listen=127.0.0.1", f"--port={port}",
         f"--base-path={base}", str(base)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        else:
            raise RuntimeError("git daemon did not start")
        yield base, f"git://127.0.0.1:{port}"
    finally:
        proc.terminate()
        proc.wait(5)


class GitHarness(Harness):
    """A bare origin served by the daemon, a working clone that pushes to it with file access (the
    writer), and connectors that fetch over git:// (the read-only credential)."""

    def __init__(self, base: Path, daemon_url: str, tmp: Path) -> None:
        self.hasher = HASHER
        self.scopes = [{"path": "CLAUDE.md"}, {"path": "docs/AGENTS.md"}]
        self.read_only_errors = (subprocess.CalledProcessError,)
        name = f"r{next(_names)}.git"
        self.origin = base / name
        git(base, "init", "-q", "--bare", "-b", "main", str(self.origin))
        self.url = f"{daemon_url}/{name}"
        self.tmp = tmp / name
        self.work = new_repo(self.tmp / "work", str(self.origin))
        self.files: dict[str, dict[str, str]] = {}  # path -> slug -> body
        self.count = itertools.count()
        commit(self.work, {"README.md": "# Readme\nNot a memory file.\n"}, "init")
        git(self.work, "push", "-q", "origin", "main")
        self.mirrors = itertools.count()

    def connector(self, throttle: Throttle | None = None) -> Connector:
        return connector(self.url, self.tmp / f"mirror{next(self.mirrors)}", throttle)

    def memory_text(self, native_id: str, written: str) -> str:
        return f"# {native_id.split('#')[1]}\n{written}"

    def _save(self, path: str, message: str) -> None:
        body = "\n\n".join(f"# {slug}\n{text}" for slug, text in self.files[path].items())
        commit(self.work, {path: body + "\n"}, message)
        git(self.work, "push", "-q", "origin", "main")

    def write(self, text: str, scope: Mapping[str, str]) -> str:
        slug = f"memory-{next(self.count)}"
        self.files.setdefault(scope["path"], {})[slug] = text
        self._save(scope["path"], "add")
        return f"{scope['path']}#{slug}"

    def update(self, native_id: str, text: str) -> None:
        path, slug = native_id.split("#")
        self.files[path][slug] = text
        self._save(path, "update")

    def delete(self, native_id: str) -> None:
        path, slug = native_id.split("#")
        del self.files[path][slug]
        self._save(path, "delete")

    def write_with_read_credentials(self) -> None:
        git(self.work, "push", "-q", self.url, "main:refs/heads/attempt")


class TestGitContract(ConnectorContract):
    @pytest.fixture(autouse=True)
    def _setup(self, daemon, tmp_path) -> None:
        self.base, self.daemon_url = daemon
        self.tmp = tmp_path

    def make_harness(self) -> Harness:
        return GitHarness(self.base, self.daemon_url, self.tmp)

    def validate(self, event: Mapping[str, object], schema: str) -> None:
        check(event, schema)


def test_the_read_only_url_really_fetches_and_really_refuses_a_push(daemon, tmp_path):
    """Criterion 11, the positive side: the same git:// URL serves fetches, so the refusal is the
    daemon's, not a typo."""
    h = GitHarness(*daemon, tmp_path)
    nid = h.write("Served over git://.", h.scopes[0])
    c = h.connector()
    assert c.start_cursor() == git(h.work, "rev-parse", "HEAD").strip()
    assert [o.native_value for o in c.snapshot_all()] == [nid]
    with pytest.raises(subprocess.CalledProcessError):
        h.write_with_read_credentials()
    assert "attempt" not in git(h.origin, "branch")


@pytest.mark.parametrize("case", [c for c in SECTIONS["cases"] if "text" in c], ids=lambda c: c["name"])
def test_snapshot_sections_match_the_shared_vectors(case, tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {case["path"]: case["text"].encode("utf-8")})
    c = connector(str(repo), tmp_path / "mirror")
    seen = checked(list(c.snapshot_all()))
    head = git(repo, "rev-parse", "HEAD").strip()
    for o in seen:  # the version at HEAD; the history before it is not walked
        assert (o.event["native_version_ref"], o.event["precision"], o.event["store_ts"]) == (
            head,
            "coarse",
            None,
        )
    assert [(o.event["native_id"], o.event["content_hash"]) for o in seen] == [
        ({"v": s["native_id"], "h": s["native_hash"]}, s["content_hash"]) for s in case["sections"]
    ]


def test_commit_walk_joins_the_hook_and_links_the_run(tmp_path):
    """Store ref, native ids and content hashes equal memvoy-hook's for the same repository; the commit
    gives the version ref, time, author hash and run (the Memvoy-Run trailer the hook's commit-msg adds)."""
    origin = tmp_path / "origin"
    url = f"file://{origin}"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    work = new_repo(tmp_path / "work", url)
    before = "Intro.\n\n# Build\nRun make.\n\n# Tests\nRun pytest.\n"
    commit(work, {"CLAUDE.md": before, "README.md": "# Readme\n"}, "init")
    git(work, "push", "-q", "origin", "main")
    c = connector(url, tmp_path / "mirror")
    cursor = c.start_cursor()

    run = _context.framework_run_ref(HASHER, "session-of-claude-code")
    after = f"Intro.\n\n# Build\nRun make -j. {CANARY}\n\n# Lint\nRun ruff.\n"
    sha = commit(work, {"CLAUDE.md": after}, f"Edit memory\n\n{gitc.TRAILER}: {run}")
    git(work, "push", "-q", "origin", "main")
    seen = checked(drain(c, cursor)[0])

    hook = section_hashes(HASHER, "CLAUDE.md", after.encode())
    assert hook is not None
    local = "--date=format-local:%Y-%m-%dT%H:%M:%S"
    stamp = git(work, "show", "-s", "--format=%cd", local, sha, TZ="UTC").strip()
    versions = [o for o in seen if o.kind == "version.observed"]
    assert {o.native_value: o.event["content_hash"] for o in versions} == {
        nid: hook[nid][0] for nid in ("CLAUDE.md#build", "CLAUDE.md#lint")
    }
    for o in versions:
        assert o.event["store"] == {"kind": "git", "ref": repo_store_ref(url, HASHER)}
        assert o.event["native_id"] == {"v": o.native_value, "h": HASHER.native(str(o.native_value))}
        assert o.event["native_version_ref"] == sha and o.event["store_ts"] == f"{stamp}.000000Z"
        assert o.event["store_author"] == HASHER.native("dev.person@example.com")  # EMAIL, case-folded
        assert o.event["run"] == {"ref": run, "link_source": "framework"}
        assert (o.event["observation"], o.event["precision"], o.event["history"]) == ("poll", "exact", "full")
    (absent,) = [o for o in seen if o.kind == "record.absent"]
    assert absent.native_value == "CLAUDE.md#tests" and absent.event["store_ts"] == f"{stamp}.000000Z"


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        (["01J9ZK3V8Q4M7N2P5R6S8T0W1X"], True),
        (["0f9c2d6e-1b7a-4c3d-9e8f-123456789abc"], True),
        ([HASHER.native("thread-of-jane")], True),
        (["jane@acme.com"], False),
        (["01J9ZK3V8Q4M7N2P5R6S8T0W1X", "01J9ZK3V8Q4M7N2P5R6S8T0W1Y"], False),
        ([], False),
    ],
)
def test_only_one_well_formed_run_trailer_links_a_run(value, kept):
    assert gitc.run_ref(value) == (value[0] if kept else None)


def test_a_hand_written_trailer_links_no_run(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"README.md": "x"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    commit(repo, {"CLAUDE.md": "# A\nb\n"}, f"m\n\n{gitc.TRAILER}: jane@acme.com")
    (seen,) = checked(drain(c, cursor)[0])
    assert "run" not in seen.event


@pytest.mark.parametrize("page", [100, 1])  # 1: the merge cannot know what an earlier page sent
@pytest.mark.parametrize("resolution", ["ours", "theirs"])
def test_a_merge_walk_ends_at_the_merge_result(tmp_path, monkeypatch, resolution, page):
    monkeypatch.setattr(gitc, "MAX_COMMITS", page)
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# Note\nbase\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "checkout", "-q", "-b", "side")
    side = commit(repo, {"CLAUDE.md": "# Note\nside\n"})
    git(repo, "checkout", "-q", "main")
    main = commit(repo, {"CLAUDE.md": "# Note\nmain\n"})
    if resolution == "ours":
        git(repo, "merge", "-q", "-s", "ours", "-m", "merge", "side")
    else:
        git(repo, "merge", "-q", "-X", "theirs", "-m", "merge", "side")
    seen = checked(drain(c, cursor)[0])
    refs = {o.event["native_version_ref"] for o in seen}
    assert {side, main} <= refs  # every commit's own change is observed
    want = "# Note\nmain" if resolution == "ours" else "# Note\nside"
    assert seen[-1].native_value == "CLAUDE.md#note" and seen[-1].event["content_hash"] == HASHER.content(
        want
    )


def test_a_side_branch_change_merged_as_is_keeps_its_own_commit(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# Note\nbase\n", "README.md": "a"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "checkout", "-q", "-b", "side")
    side = commit(repo, {"CLAUDE.md": "# Note\nside\n"})
    git(repo, "checkout", "-q", "main")
    commit(repo, {"README.md": "b"})
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "side")
    (seen,) = checked(drain(c, cursor)[0])
    assert seen.event["native_version_ref"] == side


def test_each_commit_is_observed_only_for_the_sections_it_changed(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# A\na0\n\n# B\nb0\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "checkout", "-q", "-b", "side")
    side = commit(repo, {"CLAUDE.md": "# A\na0\n\n# B\nb1\n"})
    git(repo, "checkout", "-q", "main")
    main = commit(repo, {"CLAUDE.md": "# A\na1\n\n# B\nb0\n"})
    git(repo, "merge", "-q", "-m", "merge", "side")  # a clean merge: A from main, B from side
    seen = checked(drain(c, cursor)[0])
    assert sorted((o.native_value, o.event["native_version_ref"]) for o in seen) == [
        ("CLAUDE.md#a", main),
        ("CLAUDE.md#b", side),
    ]


def test_commits_are_walked_parents_first_even_with_skewed_clocks(tmp_path, monkeypatch):
    """A parent dated after its child must still come first, or a page boundary would skip it."""
    monkeypatch.setattr(gitc, "MAX_COMMITS", 1)
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# Note\nr\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()

    def at(year: int, files: Mapping[str, str]) -> str:
        monkeypatch.setenv("GIT_COMMITTER_DATE", f"{year}-01-01T00:00:00Z")
        try:
            return commit(repo, files)
        finally:
            monkeypatch.delenv("GIT_COMMITTER_DATE")

    b = at(2035, {"CLAUDE.md": "# Note\nb\n"})
    git(repo, "checkout", "-q", "-b", "side")
    s = at(2025, {"AGENTS.md": "# Other\ns\n"})
    git(repo, "checkout", "-q", "main")
    m = at(2020, {"CLAUDE.md": "# Note\nm\n"})
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "side")
    seen = checked(drain(c, cursor)[0])
    refs = [o.event["native_version_ref"] for o in seen]
    assert b in refs and refs.index(b) < refs.index(m) and s in refs
    note = [o for o in seen if o.native_value == "CLAUDE.md#note"]
    assert note[-1].event["content_hash"] == HASHER.content("# Note\nm")


def test_changes_page_through_commits_and_resume_from_the_last_sha(tmp_path, monkeypatch):
    monkeypatch.setattr(gitc, "MAX_COMMITS", 2)
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"README.md": "x"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    shas = [commit(repo, {"CLAUDE.md": f"# Note\nv{i}\n"}) for i in range(5)]
    batch = c.changes(cursor)
    assert batch.more and batch.next_cursor == f"{cursor}..{shas[-1]}@{shas[1]}"
    assert [o.event["native_version_ref"] for o in batch.observations] == shas[:2]
    later = commit(repo, {"CLAUDE.md": "# Note\nlater\n"})  # not part of the paged walk
    batch = c.changes(batch.next_cursor)
    assert batch.more and batch.next_cursor == f"{cursor}..{shas[-1]}@{shas[3]}"
    batch = c.changes(batch.next_cursor)  # the walk ends at its target, then the next call fetches
    assert batch.more and batch.next_cursor == shas[-1] and len(batch.observations) == 1
    seen, last = drain(c, batch.next_cursor)
    assert [o.event["native_version_ref"] for o in seen] == [later] and last == later
    assert c.changes(last) == memvoy_connectors.ChangeBatch([], last)
    from_start, _ = drain(c, None)  # a paged walk of the whole history
    assert [o.event["native_version_ref"] for o in from_start] == [
        *shas,
        later,
    ]  # the first commit has no memory


def test_whole_history_from_no_cursor_and_an_empty_repository(tmp_path):
    repo = new_repo(tmp_path / "repo")
    c = connector(str(repo), tmp_path / "mirror")
    assert (
        c.start_cursor() == ""
        and c.discover() == []
        and c.changes("") == memvoy_connectors.ChangeBatch([], "")
    )
    first = commit(repo, {"CLAUDE.md": "# One\na\n"})
    second = commit(repo, {"AGENTS.md": "# Two\nb\n", "notes.md": "# Not memory\n"})
    seen, cursor = drain(c, None)
    assert [(o.native_value, o.event["native_version_ref"]) for o in checked(seen)] == [
        ("CLAUDE.md#one", first),
        ("AGENTS.md#two", second),
    ]
    assert cursor == second
    scopes = [memvoy_connectors.ScopeInfo({"path": p}) for p in ("AGENTS.md", "CLAUDE.md")]
    assert c.discover() == scopes  # notes.md is not a memory file


def test_a_renamed_memory_file_is_absent_under_its_old_path(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# Note\nkept body\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "mv", "CLAUDE.md", "AGENTS.md")
    commit(repo, {})
    seen = checked(drain(c, cursor)[0])
    assert sorted((o.kind, o.native_value) for o in seen) == [
        ("record.absent", "CLAUDE.md#note"),
        ("version.observed", "AGENTS.md#note"),
    ]


def test_a_hung_fetch_is_stopped_within_its_timeout(tmp_path):
    with socket.socket() as server:  # accepts the connection, never answers
        server.bind(("127.0.0.1", 0))
        server.listen()
        url = f"git://127.0.0.1:{server.getsockname()[1]}/r.git"
        c = connector(url, tmp_path / "mirror", fetch_timeout_s=1)
        started = time.monotonic()
        with pytest.raises(gitc.GitTimeout, match="^git timed out$"):
            c.start_cursor()
        assert time.monotonic() - started < 3.5
        server.setblocking(False)
        accepted = []
        with contextlib.suppress(BlockingIOError):
            while True:
                accepted.append(server.accept()[0])
        for conn in accepted:
            conn.close()
        assert len(accepted) == 1  # no second network call after a timeout


def test_unreadable_memory_files_are_skipped_like_the_hook(tmp_path, monkeypatch):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# Keep\nkept\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    commit(
        repo,
        {"CLAUDE.md": base64.b64decode(SECTIONS["must_reject_b64"][0]), ".claude/x.md": "# Big\n" + "y" * 64},
    )
    monkeypatch.setattr(gitc, "MAX_FILE", 32)
    seen, cursor = drain(c, cursor)
    assert seen == []  # no version, and no record.absent for sections of an unreadable file
    assert c.discover() and list(c.snapshot_all()) == []
    commit(repo, {"CLAUDE.md": "# Keep\nkept again\n"})
    (again,) = drain(c, cursor)[0]
    assert again.native_value == "CLAUDE.md#keep"


def test_get_version_reads_a_past_commit(tmp_path):
    repo = new_repo(tmp_path / "repo")
    old = commit(repo, {"CLAUDE.md": f"# Note\nold {CANARY}\n", "README.md": "# Readme\n"})
    commit(repo, {"CLAUDE.md": "# Note\nnew\n"})
    c = connector(str(repo), tmp_path / "mirror")
    c.start_cursor()
    record = c.get_version("CLAUDE.md#note", old)
    assert record is not None and record.text == f"# Note\nold {CANARY}" and record.native_version_ref == old
    current = c.get("CLAUDE.md#note")
    assert current is not None and current.text == "# Note\nnew"
    assert c.get_version("CLAUDE.md#note", "0" * 40) is None
    assert c.get_version("CLAUDE.md#note", gitc.HEAD_REF) is None  # a commit SHA only, never a ref name
    assert c.get("README.md#readme") is None and c.get("CLAUDE.md") is None


def test_bad_cursor_and_unknown_commit(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# A\nb\n"})
    c = connector(str(repo), tmp_path / "mirror")
    for bad in ("HEAD~1", "..", f"..{'a' * 40}", f"{'a' * 40}..{'b' * 40}@HEAD"):
        with pytest.raises(ValueError, match="not a git cursor"):
            c.changes(bad)
    with pytest.raises(gitc.CursorLost, match="^the cursor commit is not in the mirror$"):
        c.changes("1" * 40)  # e.g. state restored from elsewhere: the host re-snapshots


def test_git_errors_never_carry_the_url(tmp_path):
    url = "https://x-access-token:CANARY-git-token@127.0.0.1:9/o/r.git"
    c = connector(url, tmp_path / "mirror", fetch_timeout_s=5)
    with pytest.raises(gitc.GitError) as err:
        c.start_cursor()
    assert "CANARY" not in str(err.value) and "CANARY" not in repr(err.value)
    assert "CANARY" not in c.builder.store["ref"]


def test_deploy_key_and_clean_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    mirror = tmp_path / "mirror dir"
    c = memvoy_connectors.load("git")(
        {"url": "git@github.com:o/r.git", "mirror_dir": str(mirror)},
        {"ssh_key_file": "/keys/deploy key", "known_hosts_file": "/keys/known_hosts"},
        HASHER,
    )
    env = c._env()  # type: ignore[attr-defined]
    assert env["GIT_DIR"] == str(mirror)  # the host's GIT_DIR is replaced, never inherited
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull and env["HOME"] == str(mirror)
    assert env["GIT_ALLOW_PROTOCOL"] == "file:git:ssh:http:https"
    timeouts = "-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=2"
    assert env["GIT_SSH_COMMAND"] == (
        "ssh -i '/keys/deploy key' -o IdentitiesOnly=yes -o BatchMode=yes "
        f"-o UserKnownHostsFile=/keys/known_hosts -o StrictHostKeyChecking=yes {timeouts}"
    )
    tofu = memvoy_connectors.load("git")({"url": "x", "mirror_dir": "/m"}, {"ssh_key_file": "/k"}, HASHER)
    assert tofu._env()["GIT_SSH_COMMAND"].endswith(  # type: ignore[attr-defined]
        f"-o UserKnownHostsFile=/m/known_hosts -o StrictHostKeyChecking=accept-new {timeouts}"
    )
    assert "GIT_SSH_COMMAND" not in connector("/r", tmp_path / "m")._env()


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"url": "/r"}, "mirror_dir"),
        ({"url": "/r", "mirror_dir": "relative"}, "mirror_dir"),
        ({"mirror_dir": "/m"}, "url"),
        ({"url": "/r", "mirror_dir": "/m", "fetch_timeout_s": 0}, "fetch_timeout_s"),
    ],
)
def test_bad_config_is_refused(config, message):
    c = memvoy_connectors.load("git")(config, {}, HASHER)
    with pytest.raises(ValueError, match=message):
        c.start_cursor()


def test_store_ref_override(tmp_path):
    ref = repo_store_ref("https://github.com/elsewhere/r", HASHER)
    assert connector("/r", tmp_path / "m", store_ref=f"files={ref}").builder.store["ref"] == ref
    with pytest.raises(ValueError, match="store_ref"):
        connector("/r", tmp_path / "m", store_ref="not a ref")


# --- review #64: hostile repository content ----------------------------------------------------


def commit_message_file(tmp_path: Path, message: bytes) -> str:
    path = tmp_path / "msg"
    path.write_bytes(message)
    return str(path)


@pytest.mark.parametrize("where", ["trailer", "email"])
def test_commit_content_never_becomes_structure_or_an_argument(tmp_path, where):
    """Record and field separators and option-like text in a message or email stay values."""
    victim = tmp_path / "PWNED"
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"README.md": "x"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    evil = f"x\x1e{'a' * 40}\x1f--output={victim}\x1f2026-01-01T00:00:00Z\x1fe@x\x1fz"
    (repo / "CLAUDE.md").write_text("# Note\nbody\n")
    git(repo, "add", "-A")
    if where == "trailer":
        msg = commit_message_file(tmp_path, f"m\n\n{gitc.TRAILER}: {evil}\n".encode())
        git(repo, "commit", "-q", "-F", msg)
    else:
        git(repo, "commit", "-q", "-m", "m", GIT_AUTHOR_EMAIL=evil.replace("\x1e", "\x1f"))
    sha = git(repo, "rev-parse", "HEAD").strip()
    (seen,) = checked(drain(c, cursor)[0])
    assert not victim.exists()
    assert seen.native_value == "CLAUDE.md#note" and seen.event["native_version_ref"] == sha
    assert "run" not in seen.event


def test_a_non_utf8_path_is_skipped_not_fatal(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"README.md": "x"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    bad = os.path.join(os.fsencode(repo), b"\xff")
    os.mkdir(bad)
    with open(os.path.join(bad, b"CLAUDE.md"), "wb") as f:
        f.write(b"# Bad\nskipped\n")
    commit(repo, {"AGENTS.md": "# Good\nkept\n"})
    assert [o.native_value for o in checked(drain(c, cursor)[0])] == ["AGENTS.md#good"]
    assert [o.native_value for o in checked(list(c.snapshot_all()))] == ["AGENTS.md#good"]
    assert c.discover() == [memvoy_connectors.ScopeInfo({"path": "AGENTS.md"})]  # no scope for it either


def test_a_section_whose_id_is_too_long_is_skipped_not_fatal(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"README.md": "x"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    commit(repo, {"CLAUDE.md": f"# {'h' * 2000}\nlong\n\n# Short\nkept\n"})
    assert [o.native_value for o in checked(drain(c, cursor)[0])] == ["CLAUDE.md#short"]
    assert [o.native_value for o in checked(list(c.snapshot_all()))] == ["CLAUDE.md#short"]


def test_a_force_push_sends_sections_of_the_dropped_history_absent(tmp_path):
    origin = tmp_path / "origin"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    work = new_repo(tmp_path / "work", str(origin))
    base = commit(work, {"CLAUDE.md": "# Keep\nkept\n"})
    git(work, "push", "-q", "origin", "main")
    c = connector(str(origin), tmp_path / "mirror")
    commit(work, {"CLAUDE.md": "# Keep\nkept\n\n# Secret\nleaked\n"})
    git(work, "push", "-q", "origin", "main")
    cursor = c.start_cursor()  # the connector has seen #secret
    git(work, "reset", "-q", "--soft", base)
    new = commit(work, {"CLAUDE.md": "# Keep\nkept, rewritten\n"}, "rewrite")
    git(work, "push", "-q", "--force", "origin", "main")
    git(origin, "gc", "-q", "--prune=now")
    seen, last = drain(c, cursor)
    gaps = [o for o in seen if o.kind == "gap"]
    assert [g.event["reason"] for g in gaps] == ["history_rewritten"]
    seen = [o for o in seen if o.kind != "gap"]
    assert sorted((o.kind, o.native_value) for o in checked(seen)) == [
        ("record.absent", "CLAUDE.md#secret"),
        ("version.observed", "CLAUDE.md#keep"),
    ]
    assert last == new and all(o.event.get("native_version_ref", new) == new for o in seen)
    assert git(tmp_path / "mirror", "config", "gc.auto").strip() == "0"


def test_a_force_push_reports_a_history_rewritten_gap(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# A\na\n"})
    old = commit(repo, {"CLAUDE.md": "# A\nb\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "reset", "-q", "--hard", "HEAD~1")
    commit(repo, {"CLAUDE.md": "# A\nc\n"})
    batch = c.changes(cursor)
    assert old and [g.event["reason"] for g in batch.gaps] == ["history_rewritten"]
    (gap,) = checked(batch.gaps)
    assert gap.event["source"] == "connector" and "producer_ulid" not in gap.event  # the Emitter adds it
    assert c.changes(batch.next_cursor).gaps == []  # once, not on every later poll


def test_a_failed_fetch_of_a_known_repository_does_not_ask_again(tmp_path, monkeypatch):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# A\na\n"})
    c = connector(str(repo), tmp_path / "mirror")
    c.start_cursor()
    shutil.rmtree(repo)
    calls: list[str] = []
    real = c._git

    def spy(*args: str, **kw: object) -> bytes:
        calls.append(args[0])
        return real(*args, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(c, "_git", spy)
    with pytest.raises(gitc.GitError):
        c.start_cursor()
    assert "fetch" in calls and "ls-remote" not in calls


def running_with(needle: str) -> list[int]:
    """Pids of live processes whose command line contains `needle`."""
    pids = []
    for entry in os.listdir("/proc"):
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                if needle.encode() in f.read():
                    pids.append(int(entry))
        except (OSError, ValueError):
            continue
    return pids


def test_a_timed_out_fetch_stops_ssh_too(tmp_path):
    """The whole process group goes: git and the ssh it started."""
    with socket.socket() as server:  # accepts the TCP connection, never sends an SSH banner
        server.bind(("127.0.0.1", 0))
        server.listen()
        url = f"ssh://git@127.0.0.1:{server.getsockname()[1]}/r.git"
        key = tmp_path / "key"
        key.write_text("not a key")
        c = memvoy_connectors.load("git")(
            {"url": url, "mirror_dir": str(tmp_path / "mirror"), "fetch_timeout_s": 1},
            {"ssh_key_file": str(key), "known_hosts_file": str(tmp_path / "kh")},
            HASHER,
        )
        with pytest.raises(gitc.GitTimeout):
            c.start_cursor()
        time.sleep(0.3)
        assert running_with(str(key)) == []  # no ssh left behind (it would hang until the server goes)


def test_a_rewrite_names_no_author_or_run_for_changes_the_head_did_not_make(tmp_path):
    """Review #64 r2: after a force push the tree diff cannot tell which commit made a change."""
    repo = new_repo(tmp_path / "repo")
    base = commit(repo, {"CLAUDE.md": "# A\nv0\n"})
    commit(repo, {"CLAUDE.md": "# A\nv0\n\n# B\nb\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "reset", "-q", "--hard", base)
    commit(repo, {"CLAUDE.md": "# A\nv1\n"}, "bob's edit")
    run = _context.framework_run_ref(HASHER, "carol-session")
    head = commit(repo, {"README.md": "carol"}, f"carol\n\n{gitc.TRAILER}: {run}")
    seen = checked(drain(c, cursor)[0])
    assert [o.event["reason"] for o in seen if o.kind == "gap"] == ["history_rewritten"]
    seen = [o for o in seen if o.kind != "gap"]
    assert sorted((o.kind, o.native_value) for o in seen) == [
        ("record.absent", "CLAUDE.md#b"),
        ("version.observed", "CLAUDE.md#a"),
    ]
    (version,) = [o for o in seen if o.kind == "version.observed"]
    assert version.event["native_version_ref"] == head and version.event["store_ts"] is not None
    assert version.event["store_author"] is None and "run" not in version.event
    assert version.event["precision"] == "coarse"


def test_a_force_push_back_to_an_older_commit(tmp_path):
    repo = new_repo(tmp_path / "repo")
    old = commit(repo, {"CLAUDE.md": "# A\na\n"})
    commit(repo, {"CLAUDE.md": "# A\na2\n\n# B\nb\n"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "reset", "-q", "--hard", old)
    seen, last = drain(c, cursor)
    gaps = [o for o in seen if o.kind == "gap"]
    assert [g.event["reason"] for g in gaps] == ["history_rewritten"]
    seen = [o for o in seen if o.kind != "gap"]
    assert last == old
    assert sorted((o.kind, o.native_value, o.event.get("content_hash")) for o in checked(seen)) == [
        ("record.absent", "CLAUDE.md#b", None),
        ("version.observed", "CLAUDE.md#a", HASHER.content("# A\na")),
    ]


def test_a_commit_dated_past_year_9999_is_observed_without_a_time(tmp_path):
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"README.md": "x"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    commit(repo, {"CLAUDE.md": "# A\na\n"})
    raw = git(repo, "cat-file", "commit", "HEAD")
    lines = [
        " ".join([*line.split(" ")[:-2], "999999999999", "+0000"]) if line.startswith("committer ") else line
        for line in raw.split("\n")
    ]
    obj = (
        subprocess.run(
            ["git", "-C", str(repo), "hash-object", "-t", "commit", "-w", "--literally", "--stdin"],
            input="\n".join(lines).encode(),
            check=True,
            capture_output=True,
        )
        .stdout.decode()
        .strip()
    )
    git(repo, "update-ref", "refs/heads/main", obj)
    (seen,) = checked(drain(c, cursor)[0])
    assert seen.native_value == "CLAUDE.md#a" and seen.event["store_ts"] is None
    assert seen.event["native_version_ref"] == obj


def test_cursor_lost_is_the_contract_error():
    assert issubclass(gitc.CursorLost, memvoy_connectors.CursorInvalid)
    assert issubclass(gitc.CursorLost, gitc.GitError)


# --- renames (F, #37b; design 10.3 "Renames", 11.2 supersedes) ------------------------------------


def walk_after(tmp_path: Path, before: str, after: str) -> list[Observation]:
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": before})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    commit(repo, {"CLAUDE.md": after})
    return checked(drain(c, cursor)[0])


def test_a_renamed_heading_with_the_same_body_supersedes_the_old_section(tmp_path):
    body = "Run make -j. Use the cache."
    seen = walk_after(
        tmp_path,
        f"# Build\n{body}\n\n# Tests\nRun pytest.\n",
        f"# Building\n{body}\n\n# Tests\nRun pytest.\n",
    )
    assert [(o.kind, o.native_value) for o in seen] == [
        ("version.observed", "CLAUDE.md#building"),
        ("record.absent", "CLAUDE.md#build"),
    ]
    assert seen[0].event["supersedes"] == {"v": "CLAUDE.md#build", "h": HASHER.native("CLAUDE.md#build")}
    assert seen[0].event["content_hash"] == HASHER.content(f"# Building\n{body}")


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("# Build\nRun make.\n", "# Building\nRun make -j.\n"),  # the body changed too
        ("# Build\n", "# Building\n"),  # no body
        ("# A\nsame\n\n# B\nsame\n", "# C\nsame\n\n# D\nsame\n"),  # ambiguous
        ("# A\nsame\n", "# A\nsame\n\n# B\nsame\n"),  # a copy: nothing was removed
        ("Preamble text.\n", "Preamble text, edited.\n"),  # the preamble has no heading
    ],
    ids=["body-changed", "empty-body", "ambiguous", "copy", "preamble"],
)
def test_no_supersedes_without_an_unambiguous_rename(tmp_path, before, after):
    seen = walk_after(tmp_path, before, after)
    assert seen and all("supersedes" not in o.event for o in seen)


@pytest.mark.parametrize("page", [100, 1])  # 1: the merge re-sends the section, still without supersedes
def test_a_merge_commit_names_no_rename(tmp_path, monkeypatch, page):
    monkeypatch.setattr(gitc, "MAX_COMMITS", page)
    repo = new_repo(tmp_path / "repo")
    commit(repo, {"CLAUDE.md": "# Build\nbody\n", "README.md": "a"})
    c = connector(str(repo), tmp_path / "mirror")
    cursor = c.start_cursor()
    git(repo, "checkout", "-q", "-b", "side")
    side = commit(repo, {"CLAUDE.md": "# Building\nbody\n"})
    git(repo, "checkout", "-q", "main")
    commit(repo, {"README.md": "b"})
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "side")
    seen = checked(drain(c, cursor)[0])
    renamed = [o for o in seen if "supersedes" in o.event]
    assert [o.event["native_version_ref"] for o in renamed] == [side]  # the commit that renamed it
