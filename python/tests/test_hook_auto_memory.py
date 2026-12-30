"""Claude Code auto-memory layout, pinned to Claude Code 2.1.332 (task 298a7ee0)."""

from __future__ import annotations

import json
import os
import subprocess

import pytest

from memvoy.git import _auto_memory as am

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
