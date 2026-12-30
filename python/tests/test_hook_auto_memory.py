"""Claude Code auto-memory layout, pinned to Claude Code 2.1.332 (task 298a7ee0)."""

from __future__ import annotations

import json
import os
import subprocess

import pytest
from test_sdk_mem0 import KEY

from memvoy import _keys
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
