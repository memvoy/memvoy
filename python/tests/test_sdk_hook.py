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

from memvoy import _config, _events, _keys, _producer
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
    monkeypatch.setattr(_producer, "current", lambda: producer)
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
