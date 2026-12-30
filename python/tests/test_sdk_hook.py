"""memvoy-hook session-start / post-tool-use (issue #31 part b, design 9.3): file_load per loaded memory
file, file_edit with one output per changed section, short-producer delivery, never fails the session."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from test_sdk_mem0 import KEY, FakeProducer, valid
from test_sdk_sender import Collector

from memvoy import _config, _events, _keys, _producer, _storeref
from memvoy.git import _claude_md, _hook, repo_store_ref, split_sections

HASHER = _keys.Hasher(_keys.parse_hash_key(KEY))
SID = "0b6f6d3e-6c1e-4c39-9f0a-5d2c8e1f4a77"
ORIGIN = "https://x-access-token:CANARY-hook-token@github.com/o/r.git"
SECRET = "CANARY-hook-body-7f3a"
CLAUDE = f"Intro.\n\n# Build\nRun make. {SECRET}\n\n# Tests\nRun pytest.\n"


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.email", "t@example.com")
    git(root, "config", "user.name", "t")
    git(root, "remote", "add", "origin", ORIGIN)
    (root / "CLAUDE.md").write_text(CLAUDE)
    (root / "docs").mkdir()
    (root / "docs" / "AGENTS.md").write_text("# Style\nUse ruff.\n")
    (root / "README.md").write_text("# Readme\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    return root.resolve()


@pytest.fixture
def fake(monkeypatch, tmp_path):
    for k, v in {
        "MEMVOY_ENDPOINT": "https://c.test",
        "MEMVOY_TOKEN": "t",
        "MEMVOY_HMAC_KEY": KEY,
        "MEMVOY_SPILL_DIR": str(tmp_path / "spill"),
    }.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("MEMVOY_AGENT", raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    monkeypatch.setattr(_claude_md, "MANAGED_SETTINGS", (str(tmp_path / "managed-settings.json"),))
    _config.reset_for_tests()
    _config.load()
    producer = FakeProducer()
    producer.shutdown = lambda timeout=None: producer.events.append({"_shutdown": timeout})
    monkeypatch.setattr(_producer, "get", lambda settings: producer)
    monkeypatch.setattr(_producer, "shutdown_all", lambda timeout=None: producer.shutdown(timeout))
    _events._seen_runs.clear()
    yield producer
    _config.reset_for_tests()


def hook(command: str, payload: dict) -> int:
    stdin = io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode()))
    old = sys.stdin
    sys.stdin = stdin
    try:
        return _hook.main([command])
    finally:
        sys.stdin = old


def start(cwd: Path, sid: str = SID) -> int:
    return hook(
        "session-start",
        {"session_id": sid, "cwd": str(cwd), "hook_event_name": "SessionStart", "source": "startup"},
    )


def edit(path: Path, sid: str = SID, tool: str = "Edit") -> int:
    return hook(
        "post-tool-use",
        {
            "session_id": sid,
            "cwd": str(path.parent),
            "tool_name": tool,
            "tool_input": {"file_path": str(path)},
            "tool_response": {},
        },
    )


def events(producer: FakeProducer, kind: str | None = None) -> list[dict]:
    out = [e for e in producer.events if "_shutdown" not in e]
    return [e for e in out if kind is None or e["kind"] == kind]


def outputs(producer: FakeProducer) -> dict[str, tuple[str, str | None]]:
    """{native id: (event, content hash)} over every file_edit captured."""
    out = {}
    for e in events(producer, "memory.write"):
        for o in e["outputs"]:
            out[o["native_id"]["v"]] = (o["event"], o.get("content_hash"))
    return out


def hashes(rel: str, text: str) -> dict[str, str]:
    return {s.native_id: HASHER.content(s.text) for s in split_sections(rel, text.encode())}


def test_session_start_sends_run_start_and_one_file_load_per_loaded_file(repo, fake):
    (repo / ".claude").mkdir()
    (repo / ".claude" / "CLAUDE.md").write_text("# Local rules\n")
    (repo / "docs" / "CLAUDE.local.md").write_text("# Mine\n")
    assert start(repo / "docs") == 0
    got = events(fake)
    valid(got)
    run_start = got[0]
    assert run_start["kind"] == "run.start" and run_start["framework"] == "claude_code"
    assert (
        run_start["run"] == {"ref": SID, "link_source": "framework"} and run_start["agent"] == "claude-code"
    )
    assert {e.get("agent_source") for e in got} == {"store_arg"}  # the hook names Claude Code itself
    reads = events(fake, "memory.read")
    store = {"kind": "git", "ref": repo_store_ref(ORIGIN, HASHER)}
    assert all(e["store"] == store and e["op"] == "file_load" and e["run"]["ref"] == SID for e in reads)
    loaded = [[r["native_id"]["v"] for r in e["results"]] for e in reads]
    assert loaded == [
        ["CLAUDE.md#", "CLAUDE.md#build", "CLAUDE.md#tests"],
        [".claude/CLAUDE.md#local-rules"],
        ["docs/CLAUDE.local.md#mine"],
    ]  # docs/AGENTS.md: not read by default while a CLAUDE.md exists
    first = reads[0]["results"]
    assert {r["native_id"]["v"]: r["content_hash"] for r in first} == hashes("CLAUDE.md", CLAUDE)
    assert [r["rank"] for r in first] == [1, 2, 3]
    assert first[1]["native_id"]["h"] == HASHER.native("CLAUDE.md#build")
    assert fake.events[-1] == {"_shutdown": 0.3}


def test_session_without_memory_files_still_starts_the_run(repo, fake):
    (repo / "CLAUDE.md").unlink()
    start(repo)
    assert [e["kind"] for e in events(fake)] == ["run.start"]
    path = Path(_hook.session_file(_config.current(), str(repo), SID))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    state = json.loads(path.read_text())
    assert state["session_id"] == SID and state["files"] == {} and time.time() - state["updated"] < 60


def test_outside_a_repository_the_hook_does_nothing(tmp_path, fake):
    (tmp_path / "CLAUDE.md").write_text("# A\n")
    assert start(tmp_path) == 0
    assert edit(tmp_path / "CLAUDE.md") == 0
    assert events(fake) == [] and not (tmp_path / "spill").exists()


def test_edit_reports_each_changed_section_once(repo, fake):
    start(repo)
    new = "Intro.\n\n# Build\nRun make -j with all cores.\n\n# Lint\nRun ruff.\n"
    (repo / "CLAUDE.md").write_text(new)
    edit(repo / "CLAUDE.md")
    after = hashes("CLAUDE.md", new)
    assert outputs(fake) == {
        "CLAUDE.md#build": ("UPDATE", after["CLAUDE.md#build"]),
        "CLAUDE.md#lint": ("ADD", after["CLAUDE.md#lint"]),
        "CLAUDE.md#tests": ("DELETE", None),
    }
    writes = events(fake, "memory.write")
    valid(events(fake))
    assert len(writes) == 1 and writes[0]["op"] == "file_edit" and writes[0]["status"] == "ok"
    texts = {x.native_id: x.text for x in split_sections("CLAUDE.md", new.encode())}
    for o in writes[0]["outputs"]:  # fingerprints only where a sentence has 12+ code points
        fps = HASHER.fingerprints(texts[o["native_id"]["v"]]) if o["event"] != "DELETE" else []
        assert o.get("fps", []) == fps
    assert any(o.get("fps") for o in writes[0]["outputs"])
    fake.events.clear()
    edit(repo / "CLAUDE.md")  # nothing changed since the last edit: no event
    assert events(fake, "memory.write") == []


def test_edit_of_a_file_not_loaded_uses_the_committed_version(repo, fake):
    start(repo)  # docs/AGENTS.md is not loaded from the repository root
    (repo / "docs" / "AGENTS.md").write_text("# Style\nUse ruff format.\n")
    edit(repo / "docs" / "AGENTS.md")
    assert {k: v[0] for k, v in outputs(fake).items()} == {"docs/AGENTS.md#style": "UPDATE"}


def test_new_memory_file_is_all_adds_and_other_files_are_ignored(repo, fake):
    start(repo)
    (repo / ".claude").mkdir()
    (repo / ".claude" / "notes.md").write_text("# One\n# Two\n")
    edit(repo / ".claude" / "notes.md", tool="Write")
    assert {k: v[0] for k, v in outputs(fake).items()} == {
        ".claude/notes.md#one": "ADD",
        ".claude/notes.md#two": "ADD",
    }
    fake.events.clear()
    (repo / "README.md").write_text("# Changed\n")
    edit(repo / "README.md")
    hook(
        "post-tool-use",
        {"session_id": SID, "tool_name": "Bash", "tool_input": {"file_path": str(repo / "CLAUDE.md")}},
    )
    hook("post-tool-use", {"session_id": SID, "tool_name": "Edit", "tool_input": {"file_path": "CLAUDE.md"}})
    assert events(fake) == []


def test_parallel_edits_report_a_change_exactly_once(repo, fake):
    """PostToolUse hooks run concurrently for parallel tool calls; the session file lock serializes them."""
    start(repo)
    (repo / "CLAUDE.md").write_text(CLAUDE.replace("Run pytest.", "Run pytest -x."))
    threads = [threading.Thread(target=edit, args=(repo / "CLAUDE.md",)) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    writes = events(fake, "memory.write")
    assert len(writes) == 1 and [o["native_id"]["v"] for o in writes[0]["outputs"]] == ["CLAUDE.md#tests"]


@pytest.mark.parametrize(
    "command,stdin",
    [
        ("session-start", b"{not json"),
        ("session-start", b"[]"),
        ("session-start", b'{"cwd": "/"}'),
        ("post-tool-use", b'{"session_id": "s", "tool_name": "Edit", "tool_input": "x"}'),
        ("unknown", b"{}"),
    ],
)
def test_bad_input_exits_zero_silently(fake, capsys, command, stdin):
    old = sys.stdin
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin))
    try:
        assert _hook.main([command]) == 0
    finally:
        sys.stdin = old
    assert capsys.readouterr() == ("", "") and events(fake) == []


def test_an_internal_failure_exits_zero_and_still_shuts_down(repo, fake, capsys, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(_hook, "loaded_files", boom)
    assert start(repo) == 0
    assert fake.events[-1] == {"_shutdown": 0.3}
    out = capsys.readouterr()
    assert out.out == "" and SECRET not in out.err


def test_canaries_reach_no_event_session_file_or_log(repo, fake, capsys, monkeypatch):
    """The origin token and memory text never leave as plain text (headings do: they are the native id)."""
    monkeypatch.setenv("MEMVOY_HOOK_DEBUG", "1")
    start(repo)
    (repo / "CLAUDE.md").write_text(CLAUDE.replace("make", "make all"))
    edit(repo / "CLAUDE.md")
    dumped = json.dumps(fake.events)
    session = Path(_hook.session_file(_config.current(), str(repo), SID)).read_text()
    err = capsys.readouterr()
    for text in (dumped, session, err.out, err.err):
        assert "CANARY" not in text
    assert outputs(fake)["CLAUDE.md#build"][0] == "UPDATE"


def _subprocess_env(tmp_path, endpoint: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MEMVOY_")}
    env.update(
        MEMVOY_ENDPOINT=endpoint,
        MEMVOY_TOKEN="t",
        MEMVOY_HMAC_KEY=KEY,
        MEMVOY_SPILL_DIR=str(tmp_path / "spill"),
    )
    return env


def test_cli_sends_within_budget(repo, tmp_path):
    collector = Collector()
    try:
        payload = json.dumps({"session_id": SID, "cwd": str(repo), "source": "startup"})
        done = subprocess.run(
            [sys.executable, "-m", "memvoy.git._hook", "session-start"],
            input=payload.encode(),
            capture_output=True,
            env=_subprocess_env(tmp_path, collector.url),
            timeout=30,
        )
        assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""
        kinds = [e["kind"] for b in collector.batches for e in b["events"]]
        assert kinds[:2] == ["run.start", "memory.read"]
    finally:
        collector.server.shutdown()


def test_cli_spills_when_the_collector_is_down(repo, tmp_path):
    payload = json.dumps({"session_id": SID, "cwd": str(repo), "source": "startup"})
    began = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-m", "memvoy.git._hook", "session-start"],
        input=payload.encode(),
        capture_output=True,
        env=_subprocess_env(tmp_path, "http://127.0.0.1:9"),
        timeout=30,
    )
    assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""
    assert time.monotonic() - began < 10  # interpreter start plus the 0.3 s budget; CI boxes are slow
    spilled = [p for p in (tmp_path / "spill").rglob("*") if p.is_file() and "hook-sessions" not in p.parts]
    assert spilled, "unsent events must be spilled for the next process"


def test_store_ref_override_applies_only_as_a_files_pair(repo, fake, monkeypatch):
    mem0_ref = repo_store_ref("https://github.com/other/one", HASHER)
    files_ref = repo_store_ref("https://github.com/other/two", HASHER)
    for value, want in [
        (mem0_ref, repo_store_ref(ORIGIN, HASHER)),  # a single ref is the vector store's
        (f"memories={mem0_ref},files={files_ref}", files_ref),
    ]:
        monkeypatch.setenv("MEMVOY_STORE_REF", value)
        _config.reset_for_tests()
        _config.load()
        fake.events.clear()
        _events._seen_runs.clear()
        start(repo)
        assert {e["store"]["ref"] for e in events(fake, "memory.read")} == {want}


GIT_SKIPPED = [{"store_kind": "git", "reason": "unparsed_store_ref"}]


def test_an_unrecognised_origin_is_this_install_and_its_git_dir(repo, fake, tmp_path):
    """An origin outside the forms falls back to the remote-less store: nothing dropped, never merged."""
    git(repo, "remote", "set-url", "origin", "file://nas/git/r.git")  # another machine's path
    start(repo)
    machine = (tmp_path / "spill" / "auto-memory" / "machine").read_text().strip()
    config = {"url": None, "machine": machine, "path": os.path.realpath(repo / ".git")}
    want = _storeref.store_ref("git", config, HASHER)
    reads = events(fake, "memory.read")
    assert reads and {e["store"]["ref"] for e in reads} == {want}
    assert "memory_skipped" not in events(fake, "run.start")[0]


def test_with_no_install_id_an_unrecognised_origin_sends_only_a_marked_run(repo, fake, monkeypatch, caplog):
    """Every unparsed remote would share one ref, merging their sections: the run.start says so."""
    from memvoy.git import _auto_hook

    git(repo, "remote", "set-url", "origin", "file://nas/git/r.git")
    monkeypatch.setattr(_auto_hook, "machine_id", lambda spill_dir: None)
    monkeypatch.setattr(_hook, "_warned_store", False)
    start(repo)
    edit = {"session_id": SID, "cwd": str(repo), "tool_name": "Edit"}
    (repo / "CLAUDE.md").write_text(CLAUDE + "\n# New\nx\n")
    _events._seen_runs.clear()  # each hook is its own process: the edit's process sends its run.start
    hook("post-tool-use", dict(edit, tool_input={"file_path": str(repo / "CLAUDE.md")}))
    got = events(fake)
    valid(got)
    assert [(e["kind"], e.get("memory_skipped")) for e in got] == [("run.start", GIT_SKIPPED)] * 2
    assert caplog.text.count("store is not recognised") == 1
    forced = repo_store_ref("https://github.com/o/forced", HASHER)
    monkeypatch.setenv("MEMVOY_STORE_REF", "files=" + forced)
    _config.reset_for_tests()
    _config.load()
    _events._seen_runs.clear()
    fake.events.clear()
    start(repo, sid="s2")
    assert {e["store"]["ref"] for e in events(fake, "memory.read")} == {forced}
    assert "memory_skipped" not in events(fake, "run.start")[0]


def test_a_remote_less_repository_is_this_install_and_its_git_dir(repo, fake, tmp_path):
    """No origin: <install id>:path:<common git dir>. A worktree shares it; another repo does not."""
    git(repo, "remote", "remove", "origin")
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"))
    other = tmp_path / "other"
    other.mkdir()
    git(other, "init", "-q")
    (other / "CLAUDE.md").write_text(CLAUDE)
    for i, cwd in enumerate((repo, tmp_path / "wt", other)):
        start(cwd, sid=f"s{i}")
    refs = [e["store"]["ref"] for e in events(fake, "memory.read") if e["results"]]
    machine = (tmp_path / "spill" / "auto-memory" / "machine").read_text().strip()
    config = {"url": None, "machine": machine, "path": os.path.realpath(repo / ".git")}
    assert refs[0] == refs[1] == _storeref.store_ref("git", config, HASHER)
    assert refs[-1] != refs[0] and len(set(refs)) == 2


def test_a_remote_less_repository_without_an_install_id_sends_no_memory_events(repo, fake, monkeypatch):
    from memvoy.git import _auto_hook

    git(repo, "remote", "remove", "origin")
    monkeypatch.setattr(_auto_hook, "machine_id", lambda spill_dir: None)
    monkeypatch.setattr(_hook, "_warned_store", False)
    start(repo)
    got = events(fake)  # never the shared "default" ref
    assert [(e["kind"], e.get("memory_skipped")) for e in got] == [("run.start", GIT_SKIPPED)]


def test_memvoy_agent_names_the_hooks_agent_with_the_producers_source(repo, fake, monkeypatch):
    monkeypatch.setenv("MEMVOY_AGENT", "docs-bot")
    _config.reset_for_tests()
    _config.load()
    start(repo)
    got = events(fake)
    valid(got)
    assert {(e["agent"], e.get("agent_source")) for e in got} == {("docs-bot", None)}  # absent: env


# --- what Claude Code loads at start (#52 review) ------------------------------------------------


def loaded_paths(producer: FakeProducer) -> list[str]:
    return [e["results"][0]["native_id"]["v"].split("#")[0] for e in events(producer, "memory.read")]


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def set_mode(path: Path, mode: str, plugin: str = "cc-plugin-agents-md@builtin") -> None:
    write(path, json.dumps({"pluginConfigs": {plugin: {"options": {"instructionFiles": mode}}}}))


def test_memory_md_is_never_reported_as_loaded(repo, fake):
    write(repo / "MEMORY.md", "# Notes\n")
    start(repo)
    assert loaded_paths(fake) == ["CLAUDE.md"]


def test_agents_md_loads_by_default_only_without_any_claude_md(repo, fake):
    (repo / "CLAUDE.md").unlink()
    write(repo / "AGENTS.md", "# Root\n")
    write(repo / "docs" / ".claude" / "AGENTS.md", "# Dot\n")
    write(repo / "docs" / "sub" / "AGENTS.md", "# Below cwd\n")
    start(repo / "docs")
    assert loaded_paths(fake) == ["AGENTS.md", "docs/AGENTS.md", "docs/.claude/AGENTS.md"]
    for name in ("CLAUDE.local.md", ".claude/CLAUDE.md"):  # each counts as a CLAUDE.md
        fake.events.clear()
        _events._seen_runs.clear()
        write(repo / "docs" / name, "# Mine\n")
        start(repo / "docs")
        assert loaded_paths(fake) == [f"docs/{name}"]
        (repo / "docs" / name).unlink()


def test_a_claude_md_above_the_repository_turns_agents_md_off(tmp_path, repo, fake):
    (repo / "CLAUDE.md").unlink()
    write(tmp_path / "CLAUDE.md", "# Outside\n")
    start(repo / "docs")
    assert loaded_paths(fake) == []  # the outer CLAUDE.md is not in the repository


@pytest.mark.parametrize(
    ("mode", "plugin", "managed", "want"),
    [
        ("claude-md-and-agents-md", "cc-plugin-agents-md@builtin", False, ["CLAUDE.md", "docs/AGENTS.md"]),
        ("claude-md-and-agents-md", "agents-md@builtin", False, ["CLAUDE.md", "docs/AGENTS.md"]),
        ("claude-md", "cc-plugin-agents-md@builtin", False, ["CLAUDE.md"]),
        ("managed-only", "cc-plugin-agents-md@builtin", False, []),
        ("claude-md-and-agents-md", "cc-plugin-agents-md@builtin", True, ["CLAUDE.md", "docs/AGENTS.md"]),
        ("bogus", "cc-plugin-agents-md@builtin", False, ["CLAUDE.md"]),
    ],
)
def test_project_instructions_setting_decides_agents_md(tmp_path, repo, fake, mode, plugin, managed, want):
    if managed:  # managed settings win over the user's
        set_mode(tmp_path / "managed-settings.json", mode, plugin)
        set_mode(tmp_path / "claude-config" / "settings.json", "managed-only")
    else:
        set_mode(tmp_path / "claude-config" / "settings.json", mode, plugin)
    start(repo / "docs")
    assert loaded_paths(fake) == want


def test_imports_load_with_the_file_that_imports_them(repo, fake):
    write(
        repo / "CLAUDE.md",
        "# Rules\nSee @docs/a.md and @docs/my\\ notes.md but not @docs/missing.md.\n"
        'Literal `@README.md`, quoted @"docs/q.md", mail a@docs/q.md.\n'
        "<!-- @docs/q.md -->\n```\n@docs/q.md\n```\n~~~~\n```\n@docs/q.md\n~~~~\n",
    )
    write(repo / "docs" / "a.md", "@b.md\n@a.md\n")  # relative to docs/; a cycle loads once
    write(repo / "docs" / "b.md", "@c.md\n")
    write(repo / "docs" / "c.md", "@d.md\n")
    write(repo / "docs" / "d.md", "@e.md\n")  # hop 4
    write(repo / "docs" / "e.md", "# Too deep\n")  # hop 5
    write(repo / "docs" / "my notes.md", "# Spaced\n")
    write(repo / "docs" / "q.md", "# Never imported\n")
    start(repo)
    assert loaded_paths(fake) == [
        "CLAUDE.md",
        "docs/a.md",
        "docs/b.md",
        "docs/c.md",
        "docs/d.md",
        "docs/my notes.md",
    ]


def test_imports_outside_the_working_directory_or_repository_are_left_out(tmp_path, repo, fake):
    write(tmp_path / "outside.md", "# Outside\n")
    write(repo / "notes.md", "# Root notes\n")
    write(repo / "docs" / "inner.md", "# Inner\n")
    write(repo / "CLAUDE.md", f"@notes.md @docs/inner.md @{tmp_path / 'outside.md'} @../outside.md\n")
    start(repo / "docs")  # notes.md resolves outside cwd: an external import needing approval
    assert loaded_paths(fake) == ["CLAUDE.md", "docs/inner.md"]


def test_rules_without_paths_load_at_start(repo, fake):
    write(repo / ".claude" / "rules" / "style.md", "# Style\n")
    write(repo / ".claude" / "rules" / "back" / "api.md", "---\ndescription: x\n---\n# API\n")
    write(repo / ".claude" / "rules" / "scoped.md", '---\npaths:\n  - "src/**"\n---\n# Scoped\n')
    write(repo / ".claude" / "rules" / "notes.txt", "not a rule\n")
    write(repo / "docs" / "sub" / ".claude" / "rules" / "deep.md", "# Below cwd\n")
    start(repo / "docs")
    assert loaded_paths(fake) == ["CLAUDE.md", ".claude/rules/style.md", ".claude/rules/back/api.md"]


def test_imports_parser():
    text = "@a.md x @b\\ c.md `see @d.md` ``@e` x @e2`` @'f.md' y@g.md\n```py\n@h.md\n```\n@i.md\n"
    assert _claude_md.imports(text) == ["a.md", "b c.md", "i.md"]


def test_session_start_prunes_session_files_idle_for_30_days(repo, fake):
    directory = Path(_hook.session_dir(_config.current(), str(repo)))
    directory.mkdir(parents=True)
    now = time.time()
    old = now - _hook.SESSION_TTL_S - 60

    def session(name: str, updated: float | None, raw: str | None = None) -> Path:
        path = directory / f"{name}.json"
        path.write_text(raw if raw is not None else json.dumps({"v": 1, "updated": updated, "files": {}}))
        return path

    stale = session("stale", old)
    session("fresh", now - 3600)
    torn = session("torn", None, raw='{"v":1,"upd')
    session("torn-fresh", None, raw="[")
    os.utime(torn, (old, old))
    busy = session("busy", old)
    other = directory / "notes.txt"
    other.write_text("x")
    os.utime(other, (old, old))
    with open(busy) as held:
        import fcntl

        fcntl.flock(held, fcntl.LOCK_EX)
        start(repo)
    kept = {p.name for p in directory.iterdir()}
    assert kept == {"busy.json", "fresh.json", "torn-fresh.json", f"{SID}.json", "notes.txt"}
    assert not stale.exists() and not torn.exists()


# --- commit-msg and flush (#31 part c) -----------------------------------------------------------

MSG = "Fix the build\n\nLonger text.\n"


@pytest.fixture
def commit(repo, fake, monkeypatch):
    """Runs `memvoy-hook commit-msg` in the repository as Claude Code's Bash tool would; returns the
    message file's text afterwards."""
    monkeypatch.chdir(repo)
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)

    def run(message: str = MSG, sid: str | None = SID) -> str:
        if sid is not None:
            monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", sid)
        path = repo / ".git" / "COMMIT_EDITMSG"
        path.write_text(message)
        assert _hook.main(["commit-msg", ".git/COMMIT_EDITMSG"]) == 0
        return path.read_text()

    return run


def trailers(message: str) -> list[str]:
    return [line for line in message.splitlines() if line.startswith("Memvoy-Run:")]


def age(repo: Path, sid: str, seconds: float) -> None:
    path = Path(_hook.session_file(_config.current(), str(repo), sid))
    state = json.loads(path.read_text())
    state["updated"] = time.time() - seconds
    path.write_text(json.dumps(state))


def test_commit_gets_the_session_run_ref(repo, commit, capsys):
    start(repo)
    assert commit() == MSG + f"\nMemvoy-Run: {SID}\n"
    assert capsys.readouterr() == ("", "")


def test_session_id_without_a_session_file_for_this_repo_adds_no_trailer(tmp_path, repo, commit):
    other = tmp_path / "other"  # the same session, tracked in another repository only
    other.mkdir()
    git(other, "init", "-q")
    start(other)
    start(repo, sid="1f0e8a3c-0000-4000-8000-000000000001")  # the only other session here
    assert trailers(commit()) == []


def test_session_file_older_than_12_hours_adds_no_trailer(repo, commit):
    start(repo)
    age(repo, SID, _hook.RUN_WINDOW_S + 60)
    assert trailers(commit()) == []
    age(repo, SID, _hook.RUN_WINDOW_S - 60)
    assert trailers(commit()) == [f"Memvoy-Run: {SID}"]


def test_without_a_session_id_exactly_one_active_session_is_used(repo, commit):
    old = "1f0e8a3c-0000-4000-8000-000000000002"
    start(repo, sid=old)
    age(repo, old, _hook.RUN_WINDOW_S + 60)
    start(repo)
    assert trailers(commit(sid=None)) == [f"Memvoy-Run: {SID}"]


def test_without_a_session_id_two_active_sessions_add_no_trailer(repo, commit):
    start(repo)
    start(repo, sid="1f0e8a3c-0000-4000-8000-000000000003")
    assert trailers(commit(sid=None)) == []
    assert trailers(commit()) == [f"Memvoy-Run: {SID}"]  # with the id it is exact


def test_outside_claude_code_no_trailer(repo, commit, monkeypatch):
    start(repo)
    monkeypatch.setenv("CLAUDECODE", "0")
    assert trailers(commit()) == []
    assert trailers(commit(sid=None)) == []


def test_a_busy_or_torn_session_file_makes_the_count_unknown(repo, commit):
    start(repo)
    other = Path(_hook.session_file(_config.current(), str(repo), "1f0e8a3c-0000-4000-8000-000000000004"))
    other.write_text('{"v":1,"upd')  # torn, written just now: maybe a second active session
    assert trailers(commit(sid=None)) == []
    os.utime(other, (time.time() - _hook.RUN_WINDOW_S - 60,) * 2)
    assert trailers(commit(sid=None)) == [f"Memvoy-Run: {SID}"]
    import fcntl

    other.write_text(json.dumps({"v": 1, "session_id": "x", "updated": time.time() - 2 * _hook.RUN_WINDOW_S}))
    os.utime(other, (time.time() - 2 * _hook.RUN_WINDOW_S,) * 2)
    with open(other) as held:
        fcntl.flock(held, fcntl.LOCK_EX)  # a hook is writing it: that session is active again
        assert trailers(commit(sid=None)) == []
    assert trailers(commit(sid=None)) == [f"Memvoy-Run: {SID}"]
    with open(_hook.session_file(_config.current(), str(repo), SID)) as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert trailers(commit()) == []


def test_a_non_opaque_session_id_becomes_its_native_hash(repo, commit):
    start(repo, sid="my session")
    assert trailers(commit(sid="my session")) == [f"Memvoy-Run: {HASHER.native('my session')}"]


@pytest.mark.parametrize(
    "message",
    [
        "",
        "\n\n",
        "# Please enter the commit message\n#\n",
        "\n# comment\n# ------------------------ >8 ------------------------\ndiff --git a/x b/x\n+y\n",
    ],
)
def test_an_empty_message_stays_empty_so_git_aborts(repo, commit, message):
    start(repo)
    assert commit(message) == message


def test_a_dashed_body_line_does_not_end_the_message(repo, commit):
    start(repo)
    message = "Fix the build\n\nBody\n---\nmore body\n"
    assert commit(message) == message + f"\nMemvoy-Run: {SID}\n"


def test_amend_replaces_an_earlier_trailer(repo, commit):
    start(repo)
    old = MSG + "\nMemvoy-Run: 01JFZ0000000000000000000AB\n"
    assert trailers(commit(old)) == [f"Memvoy-Run: {SID}"]


def test_commit_msg_does_nothing_when_memvoy_is_disabled(repo, commit, monkeypatch):
    start(repo)
    monkeypatch.delenv("MEMVOY_ENDPOINT")
    _config.reset_for_tests()
    _config.load()
    assert trailers(commit()) == []


@pytest.mark.parametrize(
    "args", [["commit-msg"], ["commit-msg", "/nonexistent/MSG"], ["commit-msg", "a", "b"]]
)
def test_commit_msg_bad_arguments_exit_zero_silently(repo, fake, capsys, args, monkeypatch):
    monkeypatch.chdir(repo)
    monkeypatch.setenv("CLAUDECODE", "1")
    start(repo)
    assert _hook.main(args) == 0
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("verbose", [False, True])
def test_git_commit_runs_the_installed_hook(repo, tmp_path, verbose):
    env = _subprocess_env(tmp_path, "http://127.0.0.1:9")
    payload = json.dumps({"session_id": SID, "cwd": str(repo), "source": "startup"})
    cmd = [sys.executable, "-m", "memvoy.git._hook"]
    subprocess.run([*cmd, "session-start"], input=payload.encode(), env=env, timeout=30, check=True)
    hook_file = repo / ".git" / "hooks" / "commit-msg"
    hook_file.write_text(
        f'#!/bin/sh\n"{sys.executable}" -m memvoy.git._hook commit-msg "$1" || true\nexit 0\n'
    )
    hook_file.chmod(0o755)
    env.update(CLAUDECODE="1", CLAUDE_CODE_SESSION_ID=SID)
    (repo / "README.md").write_text("# Readme\nMore.\n")
    body = "Update readme\n\nBody\n---\nmore body\n"
    if verbose:  # the editor sees git's template, with the diff below a scissors line
        editor = tmp_path / "editor.py"
        editor.write_text(
            f"import sys\np = sys.argv[1]\nt = open(p).read()\nopen(p, 'w').write({body!r} + t)\n"
        )
        env["GIT_EDITOR"] = f'"{sys.executable}" "{editor}"'
        args = ["commit", "-qav"]
    else:
        args = ["commit", "-qa", "-m", body]
    run = subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True, timeout=30)
    assert run.returncode == 0 and run.stdout == b""
    assert git(repo, "log", "-1", "--format=%(trailers:key=Memvoy-Run,valueonly)").strip() == SID
    assert git(repo, "log", "-1", "--format=%B") == body + f"\nMemvoy-Run: {SID}\n\n"


def test_cli_flush_replays_what_earlier_hooks_spilled(repo, tmp_path):
    payload = json.dumps({"session_id": SID, "cwd": str(repo), "source": "startup"})
    cmd = [sys.executable, "-m", "memvoy.git._hook"]
    down = _subprocess_env(tmp_path, "http://127.0.0.1:9")
    subprocess.run([*cmd, "session-start"], input=payload.encode(), env=down, timeout=30, check=True)
    spill = tmp_path / "spill"
    assert list(spill.glob("*.spill"))
    collector = Collector()
    try:
        done = subprocess.run(
            [*cmd, "flush"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_subprocess_env(tmp_path, collector.url),
            timeout=60,
        )
        assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""
        kinds = [e["kind"] for b in collector.batches for e in b["events"]]
        assert kinds[:2] == ["run.start", "memory.read"]
        assert all(b["batch"]["priority"] == "spill" for b in collector.batches if b["events"])
        assert list(spill.glob("*.spill")) == []
    finally:
        collector.server.shutdown()
