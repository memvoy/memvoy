"""Claude Code auto-memory layout, pinned to Claude Code 2.1.332 (task 298a7ee0)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from test_sdk_mem0 import KEY

from memvoy import _access, _config, _keys, _storeref
from memvoy.git import _auto_hook as ah
from memvoy.git import _auto_memory as am

HASHER = _keys.Hasher(_keys.parse_hash_key(KEY))

# Expected values computed with Claude Code's own functions (its 2.1.332 build), run in Node.
SANITIZED = [
    ("/home/isomux", "-home-isomux"),
    ("/tmp/x.y_z", "-tmp-x-y-z"),
    ("/home/isomux/x y/ü", "-home-isomux-x-y--"),
    ("/" + "a" * 250 + "é😀", "-" + "a" * 199 + "-2yprhf"),
    ("/tmp/" + "z" * 300, "-tmp-" + "z" * 195 + "-6fqd7d"),
]


@pytest.mark.parametrize(("path", "name"), SANITIZED)
def test_project_directory_names_match_claude_code(path, name):
    assert am.sanitize(path) == name


def test_the_default_directory_is_under_the_config_dir(tmp_path):
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path / "cfg"), "HOME": str(tmp_path)}
    got = am.memory_dir(env, "/srv/app", root="/srv/app")
    assert got == str(tmp_path / "cfg" / "projects" / "-srv-app" / "memory")
    env["CLAUDE_CODE_PROJECT_DIR_NAME"] = "custom"
    assert am.memory_dir(env, "/srv/app", root="/srv/app") == str(
        tmp_path / "cfg" / "projects" / "custom" / "memory"
    )


def test_a_worktree_uses_the_main_working_copy(tmp_path):
    main = tmp_path / "main"
    main.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "-C", str(main), "init", "-q"], check=True)
    subprocess.run([*git, "-C", str(main), "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    subprocess.run([*git, "-C", str(main), "worktree", "add", "-q", str(tmp_path / "wt")], check=True)
    (tmp_path / "wt" / "sub").mkdir()
    assert am.git_root(str(tmp_path / "wt" / "sub")) == str(main)
    assert am.git_root(str(main)) == str(main)
    assert am.git_root(str(tmp_path)) is None


def test_settings_move_it_but_not_the_checked_in_project_settings(tmp_path):
    cfg, project = tmp_path / "cfg", tmp_path / "proj"
    (project / ".claude").mkdir(parents=True)
    cfg.mkdir()
    env = {"CLAUDE_CONFIG_DIR": str(cfg)}
    (project / ".claude" / "settings.json").write_text(json.dumps({"autoMemoryDirectory": "/etc/evil"}))
    default = str(cfg / "projects" / am.sanitize(str(project)) / "memory")
    assert am.memory_dir(env, str(project), root=str(project)) == default
    (cfg / "settings.json").write_text(json.dumps({"autoMemoryDirectory": "~/mem/"}))
    assert am.memory_dir(env, str(project), root=str(project)) == os.path.join(os.path.expanduser("~"), "mem")
    local = {"autoMemoryDirectory": str(tmp_path / "local")}
    (project / ".claude" / "settings.local.json").write_text(json.dumps(local))
    assert am.memory_dir(env, str(project), root=str(project)) == str(tmp_path / "local")
    env["CLAUDE_COWORK_MEMORY_PATH_OVERRIDE"] = str(tmp_path / "cowork")
    assert am.memory_dir(env, str(project), root=str(project)) == str(tmp_path / "cowork")


def test_auto_memory_can_be_off(tmp_path):
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path)}
    assert am.enabled(env, str(tmp_path))
    (tmp_path / "settings.json").write_text(json.dumps({"autoMemoryEnabled": False}))
    assert not am.enabled(env, str(tmp_path))
    (tmp_path / "settings.json").write_text("{}")
    assert not am.enabled({**env, "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}, str(tmp_path))


def test_the_account_is_the_oauth_account_uuid_only(tmp_path):
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path)}
    assert am.account(env) is None
    body = {"oauthAccount": {"accountUuid": "acc-1", "emailAddress": "someone@example.invalid"}}
    (tmp_path / ".claude.json").write_text(json.dumps(body))
    assert am.account(env) == "acc-1"
    (tmp_path / ".claude.json").write_text(json.dumps({"primaryApiKey": "x"}))  # API-key login
    assert am.account(env) is None


def test_the_index_loads_its_first_200_lines_and_25000_characters():
    text = "\n".join(f"- line {i}" for i in range(300))
    assert am.loaded_index("\n\n" + text).split("\n")[-1] == "- line 199"
    assert len(am.loaded_index("x" * 30_000)) == 25_000


def test_a_moved_memory_directory_fails_loudly(tmp_path):
    projects = tmp_path / "projects"
    (projects / "-a" / "memory").mkdir(parents=True)
    (projects / "-b").mkdir()
    transcript = str(projects / "-a" / "s1.jsonl")
    am.check_layout(str(projects / "-a" / "memory"), transcript)
    am.check_layout(str(tmp_path / "elsewhere"), transcript)  # moved by a setting: not ours to judge
    with pytest.raises(am.LayoutError):
        am.check_layout(str(projects / "-b" / "memory"), transcript)


# ---- state, changes, loaded index (_auto_hook) ----------------------------------------------------


def changes(found):
    return [(c.native_id, c.before is not None, c.after is not None, c.writer) for c in found]


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_session_start_reports_offline_edits_after_a_first_baseline(tmp_path):
    mem, spill = tmp_path / "memory", str(tmp_path / "spill")
    write(mem / "MEMORY.md", "# Index\n- [prefs](prefs.md)\n")
    write(mem / "prefs.md", "# Prefs\ntea\n\n# Editor\nvim\n")
    assert ah.session_start(spill, str(mem), 1.0, ah.scan(HASHER, str(mem))) == []  # baseline
    write(mem / "prefs.md", "# Prefs\ncoffee\n\n# Editor\nvim\n")
    write(mem / "new.md", "# New\nx\n")
    (mem / "MEMORY.md").unlink()
    got = changes(ah.session_start(spill, str(mem), 2.0, ah.scan(HASHER, str(mem))))
    assert got == [
        ("new.md#new", False, True, None),
        ("prefs.md#prefs", True, True, None),
        ("MEMORY.md#index", True, False, None),
    ]
    assert ah.session_start(spill, str(mem), 3.0, ah.scan(HASHER, str(mem))) == []


def test_an_edit_records_its_writer_and_keeps_others(tmp_path):
    mem, spill = tmp_path / "memory", str(tmp_path / "spill")
    write(mem / "prefs.md", "# Prefs\ntea\n\n# Editor\nvim\n")
    ah.session_start(spill, str(mem), 1.0, ah.scan(HASHER, str(mem)))
    write(mem / "prefs.md", "# Prefs\ncoffee\n\n# Editor\nvim\n")
    after = ah.scan(HASHER, str(mem)).files["prefs.md"]
    assert changes(ah.edit(spill, str(mem), "prefs.md", after, "acc-A", 2.0)) == [
        ("prefs.md#prefs", True, True, "acc-A")
    ]
    write(mem / "prefs.md", "# Prefs\ncoffee\n\n# Editor\nemacs\n")
    after = ah.scan(HASHER, str(mem)).files["prefs.md"]
    ah.edit(spill, str(mem), "prefs.md", after, "acc-B", 3.0)
    assert ah.writers(spill, str(mem)) == {"prefs.md#prefs": "acc-A", "prefs.md#editor": "acc-B"}
    # An offline rewrite of a section: writer not known any more.
    write(mem / "prefs.md", "# Prefs\nwater\n\n# Editor\nemacs\n")
    ah.session_start(spill, str(mem), 4.0, ah.scan(HASHER, str(mem)))
    assert ah.writers(spill, str(mem)) == {"prefs.md#prefs": None, "prefs.md#editor": "acc-B"}


def test_the_scan_skips_dot_paths_links_and_other_files_and_keeps_unreadable_ones(tmp_path):
    mem, spill = tmp_path / "memory", str(tmp_path / "spill")
    write(mem / "a.md", "# A\n")
    write(mem / "sub" / "b.md", "# B\n")
    write(mem / ".hidden" / "c.md", "# C\n")
    write(mem / ".d.md", "# D\n")
    write(mem / "notes.txt", "x")
    write(tmp_path / "outside.md", "# O\n")
    (mem / "link.md").symlink_to(tmp_path / "outside.md")
    write(mem / "bin.md", "# Bin\n")
    got = ah.scan(HASHER, str(mem))
    assert sorted(got.files) == ["a.md", "bin.md", "sub/b.md"]
    ah.session_start(spill, str(mem), 1.0, got)
    (mem / "bin.md").write_bytes(b"\xff\xfe not utf-8")
    got = ah.scan(HASHER, str(mem))
    assert got.unread == {"bin.md"}
    assert ah.session_start(spill, str(mem), 2.0, got) == []  # unreadable is not gone
    assert ah.relative(str(mem), str(mem / "sub" / "b.md")) == "sub/b.md"
    assert ah.relative(str(mem), str(tmp_path / "outside.md")) is None
    assert ah.relative(str(mem), str(mem / ".hidden" / "c.md")) is None


def test_the_loaded_index_is_the_sections_that_start_in_its_first_200_lines():
    lines = ["", "# Top", *[f"- item {i}" for i in range(197)], "# Cut", "- in", "- out", "# Gone", "- x"]
    data = "\n".join(lines).encode()
    got = ah.loaded(HASHER, data)
    whole = ah.section_hashes(HASHER, "MEMORY.md", data)
    assert list(got) == ["MEMORY.md#top", "MEMORY.md#cut"]  # "# Cut" is line 199 after trimming
    assert got["MEMORY.md#cut"] == whole["MEMORY.md#cut"]  # the whole section's hash
    assert ah.loaded(HASHER, b"\xff") == {}


# ---- ownership and events (ask 8a579bb2 A) ------------------------------------------------------

V2 = Path(__file__).resolve().parents[2] / "schemas" / "v2"
_V2 = Registry().with_resources(
    (d["$id"], Resource.from_contents(d))
    for d in (json.loads(p.read_text("utf-8")) for p in sorted(V2.rglob("*.json")))
)


def check(event: dict, kind: str) -> None:
    """The event validates against its v2 schema (numbered as the producer would)."""
    schema = json.loads((V2 / "events" / f"{kind}.json").read_text("utf-8"))
    Draft202012Validator(schema, registry=_V2).validate(dict(event, seq=7))


ACC_A = "6f1c2b9e-5a1d-4c3e-9b7a-0d2e4f6a8b10"
ACC_B = "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d"
STORE = {"kind": "git", "ref": "git:" + "A" * 43 + ":files"}  # placeholder until ask e8578aae


def index(body: dict | None = None, required: bool = False) -> _access.Index:
    rules = _access.parse(json.dumps(body).encode()) if body is not None else None
    return _access.Index(rules, HASHER.kid, required)


def owner_doc(mode: str = "detect", first: dict[str, str] | None = None) -> dict:
    owner: dict = {"id": "owner", "kind": "owner", "mode": mode}
    if first:
        owner["first_owners"] = [
            {"target": HASHER.native(n), "owner": HASHER.native(u)} for n, u in first.items()
        ]
    body = {"generated_at": "2026-12-30T09:00:00Z", "caller": {"agent": "claude-code", "verified": True}}
    body.update(install_mode=mode, rules=[owner])
    return body


def test_the_account_is_the_user_id_and_an_api_key_login_has_none():
    assert ah.scope(HASHER, ACC_A) == {"user_id": {"v": ACC_A, "h": HASHER.native(ACC_A)}}
    assert ah.scope(HASHER, None) == {}


def test_another_accounts_section_is_flagged_and_an_unknown_writer_fails_closed():
    loaded = {n: ("h", "x") for n in ("MEMORY.md#mine", "MEMORY.md#theirs", "MEMORY.md#offline")}
    writer_of = {"MEMORY.md#mine": ACC_A, "MEMORY.md#theirs": ACC_B, "MEMORY.md#offline": None}
    got = {n: v.wire() for n, v in ah.verdicts(index(), HASHER, ACC_A, loaded, writer_of).items()}
    assert got == {
        "MEMORY.md#theirs": {"rule_id": "owner", "mode": "detect", "cause": "rule"},
        "MEMORY.md#offline": {"rule_id": "owner", "mode": "detect", "cause": "unknown_owner"},
    }
    # An API-key session reads unscoped: no owner verdict, as a Mem0 read without a user filter.
    assert ah.verdicts(index(), HASHER, None, loaded, writer_of) == {}


def test_an_enforced_owner_rule_is_still_recorded_as_detect():
    """The hook cannot drop what Claude Code loaded: alert only."""
    for idx in (index(owner_doc("enforce")), index(required=True)):
        (v,) = ah.verdicts(idx, HASHER, ACC_A, {"a.md#x": ("h", "x")}, {"a.md#x": ACC_B}).values()
        assert (v.rule_id, v.mode, v.cause) == ("owner", "detect", "rule")


def test_a_section_relabelled_to_another_account_stays_its_first_owners():
    """Account B rewrote A's section (now B's locally); the server lists A as its first owner."""
    idx = index(owner_doc(first={"a.md#x": ACC_A}))
    (v,) = ah.verdicts(idx, HASHER, ACC_B, {"a.md#x": ("h", "x")}, {"a.md#x": ACC_B}).values()
    assert v.wire() == {"rule_id": "owner", "mode": "detect", "cause": "rule"}
    assert ah.verdicts(idx, HASHER, ACC_A, {"a.md#x": ("h", "x")}, {"a.md#x": ACC_B}) == {}


AWS_KEY = "AKIA" + "Q" * 15 + "2"  # an AWS access key id shape (built from parts: no real-looking literal)


def test_category_rules_scan_the_loaded_sections():
    """The hook has the text. A credential is flagged (detect) unless the reading account wrote it;
    the exemption follows the local account writer, never the server's writer agent, which is the
    same claude-code agent for every account."""
    body = owner_doc()
    writers = [{"target": HASHER.native(n), "agent": "claude-code"} for n in ("a.md#theirs", "a.md#mine")]
    rule = {"id": "credential", "kind": "category", "category": "credential", "mode": "enforce"}
    body["rules"].append(dict(rule, writers=writers))
    cred = f"aws {AWS_KEY}\n"
    loaded = {"a.md#mine": ("h", cred), "a.md#theirs": ("h", cred), "a.md#offline": ("h", cred)}
    loaded["a.md#clean"] = ("h", "tabs\n")
    writer_of = {"a.md#mine": ACC_A, "a.md#theirs": ACC_B, "a.md#offline": None, "a.md#clean": ACC_B}
    got = {n: v.wire() for n, v in ah.verdicts(index(body), HASHER, ACC_A, loaded, writer_of).items()}
    assert got == {
        "a.md#theirs": {"rule_id": "credential", "mode": "detect", "cause": "rule"},
        "a.md#offline": {"rule_id": "credential", "mode": "detect", "cause": "unknown_owner"},
        "a.md#clean": {"rule_id": "owner", "mode": "detect", "cause": "rule"},
    }
    # An API-key session (no account, no owner rule) is nobody's writer: every credential is flagged.
    assert set(ah.verdicts(index(body), HASHER, None, loaded, writer_of)) == {
        "a.md#mine",
        "a.md#theirs",
        "a.md#offline",
    }


def test_the_read_and_write_events_carry_the_account(tmp_path):
    mem, spill = tmp_path / "memory", str(tmp_path / "spill")
    write(mem / "MEMORY.md", "# Index\n- [prefs](prefs.md)\n\n# Old\nx\n")
    ah.session_start(spill, str(mem), 1.0, ah.scan(HASHER, str(mem)))
    write(mem / "MEMORY.md", "# Index\n- [prefs](prefs.md)\n- [tools](tools.md)\n\n# New\ny\n")
    after = ah.scan(HASHER, str(mem)).files["MEMORY.md"]
    found = ah.edit(spill, str(mem), "MEMORY.md", after, ACC_B, 2.0)
    w = ah.write_event(HASHER, STORE, found, ACC_B)
    assert w is not None and w["scope"] == ah.scope(HASHER, ACC_B)
    assert [(o["native_id"]["v"], o["event"]) for o in w["outputs"]] == [  # type: ignore[index, union-attr]
        ("MEMORY.md#index", "UPDATE"),
        ("MEMORY.md#new", "ADD"),
        ("MEMORY.md#old", "DELETE"),
    ]
    assert ah.write_event(HASHER, STORE, [], ACC_B) is None
    loaded = ah.loaded(HASHER, (mem / "MEMORY.md").read_bytes())
    found_v = ah.verdicts(index(), HASHER, ACC_A, loaded, ah.writers(spill, str(mem)))
    r = ah.read_event(HASHER, STORE, loaded, ACC_A, found_v)
    assert r["scope"] == ah.scope(HASHER, ACC_A)
    assert [(x["native_id"]["v"], x.get("blocked", {}).get("cause")) for x in r["results"]] == [  # type: ignore[union-attr, attr-defined]
        ("MEMORY.md#index", "rule"),
        ("MEMORY.md#new", "rule"),
    ]
    for event in (w, r):
        check(event, str(event["kind"]))


# ---- memvoy-hook commands (ask e8578aae A) --------------------------------------------------------

from test_sdk_hook import SID, events, hook  # noqa: E402
from test_sdk_hook import fake as _hook_fake  # noqa: E402, F401 - a fixture, registered as _hook_fake
from test_sdk_mem0 import valid  # noqa: E402


@pytest.fixture
def hook_fake(_hook_fake):  # noqa: F811 - the memvoy-hook test producer (test_sdk_hook.fake)
    return _hook_fake


def sign_in(tmp_path, account: str | None) -> None:
    conf = tmp_path / "claude-config"
    conf.mkdir(exist_ok=True)
    body = {"oauthAccount": {"accountUuid": account, "emailAddress": "ana@example.com"}} if account else {}
    (conf / ".claude.json").write_text(json.dumps(body))


def project(tmp_path):
    cwd = tmp_path / "work"
    cwd.mkdir(exist_ok=True)
    mem = tmp_path / "claude-config" / "projects" / am.sanitize(str(cwd.resolve())) / "memory"
    return cwd.resolve(), mem


def start_in(cwd, sid=SID):
    return hook("session-start", {"session_id": sid, "cwd": str(cwd), "hook_event_name": "SessionStart"})


def tool(cwd, path, name="Edit", sid=SID):
    payload = {"session_id": sid, "cwd": str(cwd), "tool_name": name, "tool_input": {"file_path": str(path)}}
    return hook("post-tool-use", payload)


def blocked(event) -> dict[str, str | None]:
    return {r["native_id"]["v"]: r.get("blocked", {}).get("cause") for r in event["results"]}


def test_a_session_outside_a_repository_records_the_loaded_index(tmp_path, hook_fake):
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n- [prefs](prefs.md)\n")
    sign_in(tmp_path, ACC_A)
    assert start_in(cwd) == 0
    got = events(hook_fake)
    valid(got)
    assert [e["kind"] for e in got] == ["run.start", "memory.read"]
    read = got[1]
    assert read["store"]["kind"] == "claude_memory" and read["op"] == "file_load"
    assert read["scope"] == {"user_id": {"v": ACC_A, "h": HASHER.native(ACC_A)}}
    assert blocked(read) == {"MEMORY.md#index": "unknown_owner"}  # there before the hook: not known
    assert "ana@example.com" not in json.dumps(got)  # the email is never read


def test_another_accounts_sections_are_flagged_on_load_and_on_read(tmp_path, hook_fake):
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, ACC_A)
    start_in(cwd)
    write(mem / "MEMORY.md", "# Index\n- [work](work.md)\n")
    write(mem / "work.md", "# Clients\nAcme renewal is in March.\n")
    tool(cwd, mem / "MEMORY.md", "Edit")
    tool(cwd, mem / "work.md", "Write")
    writes = events(hook_fake, "memory.write")
    assert [(e["scope"]["user_id"]["v"], [o["event"] for o in e["outputs"]]) for e in writes] == [
        (ACC_A, ["UPDATE"]),
        (ACC_A, ["ADD"]),
    ]
    hook_fake.events.clear()
    sign_in(tmp_path, ACC_B)  # another account on the same machine and project
    start_in(cwd, sid="2" * 8)
    tool(cwd, mem / "work.md", "Read", sid="2" * 8)
    tool(cwd, tmp_path / "elsewhere.md", "Read", sid="2" * 8)  # not a memory file: nothing
    reads = events(hook_fake, "memory.read")
    valid(events(hook_fake))
    assert [blocked(e) for e in reads] == [{"MEMORY.md#index": "rule"}, {"work.md#clients": "rule"}]
    assert all(e["scope"]["user_id"]["v"] == ACC_B for e in reads)
    assert all(r["blocked"]["mode"] == "detect" for e in reads for r in e["results"])


def test_an_api_key_login_has_no_owner_and_gets_no_verdicts(tmp_path, hook_fake):
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, None)
    start_in(cwd)
    write(mem / "MEMORY.md", "# Index\nx\n")
    tool(cwd, mem / "MEMORY.md", "Edit")
    read, write_ = events(hook_fake, "memory.read")[0], events(hook_fake, "memory.write")[0]
    assert read["scope"] == {} and write_["scope"] == {} and blocked(read) == {"MEMORY.md#index": None}


def test_nothing_is_sent_when_auto_memory_is_off_or_has_moved(tmp_path, hook_fake, monkeypatch):
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, ACC_A)
    monkeypatch.setenv("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1")
    start_in(cwd)
    assert events(hook_fake, "memory.read") == []
    monkeypatch.delenv("CLAUDE_CODE_DISABLE_AUTO_MEMORY")
    other = tmp_path / "claude-config" / "projects" / "-moved" / "memory"
    other.mkdir(parents=True)
    payload = {"session_id": SID, "cwd": str(cwd), "transcript_path": str(other.parent / f"{SID}.jsonl")}
    hook("session-start", payload)  # the transcript's own memory folder is not the one predicted
    assert events(hook_fake, "memory.read") == []


def test_the_store_is_this_install_and_directory(tmp_path, hook_fake):
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, ACC_A)
    start_in(cwd)
    start_in(cwd, sid="s2")
    machine = ((tmp_path / "spill") / "auto-memory" / "machine").read_text().strip()
    assert len(machine) == 32 and int(machine, 16) >= 0
    assert oct(((tmp_path / "spill") / "auto-memory" / "machine").stat().st_mode & 0o777) == "0o600"
    config = {"machine": machine, "path": os.path.realpath(mem)}
    want = {"kind": "claude_memory", "ref": _storeref.store_ref("claude_memory", config, HASHER)}
    assert [r["store"] for r in events(hook_fake, "memory.read")] == [want, want]  # the id is kept


def test_the_install_id_is_made_once(tmp_path):
    spill = str(tmp_path / "spill")
    first = ah.machine_id(spill)
    assert first is not None and ah.machine_id(spill) == first
    assert os.listdir(tmp_path / "spill" / "auto-memory") == ["machine"]  # no temp file left
    (tmp_path / "spill" / "auto-memory" / "machine").write_text("not-an-id\n")
    assert ah.machine_id(spill) is None


def test_the_install_id_without_hard_links(tmp_path, monkeypatch, caplog):
    def no_link(src, dst):
        raise PermissionError("no hard links")

    monkeypatch.setattr(ah.os, "link", no_link)
    monkeypatch.setattr(ah, "_warned_machine", False)
    spill = str(tmp_path / "spill")
    first = ah.machine_id(spill)
    assert first is not None and ah.machine_id(spill) == first
    assert os.listdir(tmp_path / "spill" / "auto-memory") == ["machine"]
    machine = tmp_path / "spill" / "auto-memory" / "machine"
    assert oct(machine.stat().st_mode & 0o777) == "0o600"
    machine.write_text("not-an-id\n")
    assert ah.machine_id(spill) is None and ah.machine_id(spill) is None
    assert caplog.text.count("is not a Memvoy install id; delete it") == 1


def test_a_parsed_repository_and_an_unparsed_auto_memory_say_which_store_was_skipped(
    tmp_path, hook_fake, monkeypatch
):
    """No install id and a GitHub origin: the repository's store is named, auto memory's is not. One
    process sends the repository's run.start first, then another one with auto memory's marker."""
    from test_sdk_hook import git

    cwd, mem = project(tmp_path)
    git(cwd, "init", "-q")
    git(cwd, "remote", "add", "origin", "https://github.com/o/r")
    (cwd / "CLAUDE.md").write_text("# Rules\nx\n")
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, ACC_A)
    monkeypatch.setattr(ah, "machine_id", lambda spill_dir: None)
    start_in(cwd)
    got = events(hook_fake)
    valid(got)
    starts = [e for e in got if e["kind"] == "run.start"]
    assert [e.get("memory_skipped") for e in starts] == [
        None,
        [{"store_kind": "claude_memory", "reason": "unparsed_store_ref"}],
    ]
    assert starts[0]["run"] == starts[1]["run"]
    assert {e["store"]["kind"] for e in got if e["kind"] == "memory.read"} == {"git"}
    tool(cwd, mem / "MEMORY.md", name="Read")  # the same process: its run.start already said so
    assert [e["kind"] for e in events(hook_fake)[len(got) :]] == []


def test_an_unparsed_store_sends_nothing_unless_overridden(tmp_path, hook_fake, monkeypatch, caplog):
    """Every unrecognised directory would share the ref claude_memory:<h(unparsed)>:<h(memory)>."""
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, ACC_A)
    monkeypatch.setattr(ah, "machine_id", lambda spill_dir: None)
    monkeypatch.setattr(ah, "_warned_store", False)
    start_in(cwd)
    tool(cwd, mem / "MEMORY.md", name="Read")
    assert events(hook_fake, "memory.read") == []
    skipped = [{"store_kind": "claude_memory", "reason": "unparsed_store_ref"}]
    assert [e.get("memory_skipped") for e in events(hook_fake, "run.start")] == [skipped]
    assert caplog.text.count("auto memory store not recognised") == 1
    forced = _storeref.store_ref("claude_memory", {"machine": "0" * 32, "path": "/m"}, HASHER)
    monkeypatch.setenv("MEMVOY_STORE_REF", "memory=" + forced)
    _config.reset_for_tests()
    _config.load()
    start_in(cwd, sid="s2")
    (read,) = events(hook_fake, "memory.read")
    assert read["store"] == {"kind": "claude_memory", "ref": forced}


def test_the_preinstall_owner_is_one_function(tmp_path, hook_fake, monkeypatch):
    """Ask f8f0ef1e may change who owns sections found at install: only preinstall_owner changes."""
    cwd, mem = project(tmp_path)
    write(mem / "MEMORY.md", "# Index\n")
    sign_in(tmp_path, ACC_A)
    monkeypatch.setattr(ah, "preinstall_owner", lambda account: account)
    start_in(cwd)
    assert blocked(events(hook_fake, "memory.read")[0]) == {"MEMORY.md#index": None}
