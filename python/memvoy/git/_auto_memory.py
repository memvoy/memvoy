"""Claude Code auto memory: where it lives, which account wrote it (task 298a7ee0).

Auto memory is undocumented. The layout below is what Claude Code 2.1.332 does (read from its build);
tests pin it, and `check_layout` fails loudly when an install no longer matches it.

    dir   = $CLAUDE_COWORK_MEMORY_PATH_OVERRIDE
          | autoMemoryDirectory (managed, local or user settings; ~/ expanded; never the checked-in
            .claude/settings.json)
          | <config dir>/projects/<key>/memory/
    key   = $CLAUDE_CODE_PROJECT_DIR_NAME | sanitize(<git root, main working copy for a worktree> | cwd)
    files = MEMORY.md (the index, loaded at session start: trimmed, first 200 lines, 25,000 characters)
            and topic files (*.md, read on demand)

Off: autoMemoryEnabled false in settings, or CLAUDE_CODE_DISABLE_AUTO_MEMORY set to a true value.
<config dir> = $CLAUDE_CONFIG_DIR or ~/.claude. The account is `oauthAccount.accountUuid` in
$CLAUDE_CONFIG_DIR/.claude.json, else ~/.claude.json; an API-key login has none.
"""

from __future__ import annotations

import json
import os
import subprocess
import unicodedata
from collections.abc import Mapping

INDEX = "MEMORY.md"
INDEX_LINES = 200
INDEX_CHARS = 25_000
KEY_MAX = 200
_TRUE = frozenset({"1", "true", "yes", "on"})


class LayoutError(Exception):
    """The install does not match the pinned auto-memory layout."""


def _java_hash(s: str) -> int:
    """Claude Code's 32-bit string hash (h = 31*h + UTF-16 code unit, wrapping)."""
    h = 0
    for unit in _units(s):
        h = (h * 31 + unit) & 0xFFFFFFFF
    return h - (1 << 32) if h & 0x80000000 else h


def _units(s: str) -> list[int]:
    data = s.encode("utf-16-le", "surrogatepass")
    return [int.from_bytes(data[i : i + 2], "little") for i in range(0, len(data), 2)]


def _base36(n: int) -> str:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while True:
        n, r = divmod(n, 36)
        out = digits[r] + out
        if n == 0:
            return out


def sanitize(path: str) -> str:
    """A project directory name: every character outside [A-Za-z0-9] becomes "-" (per UTF-16 code unit,
    as in JavaScript); past 200 characters, the first 200, "-" and a base-36 hash of the path."""
    name = "".join(chr(c) if chr(c).isascii() and chr(c).isalnum() else "-" for c in _units(path))
    if len(name) <= KEY_MAX:
        return name
    return f"{name[:KEY_MAX]}-{_base36(abs(_java_hash(path)))}"


def config_dir(env: Mapping[str, str]) -> str:
    d = env.get("CLAUDE_CONFIG_DIR")
    return d if d else os.path.join(os.path.expanduser("~"), ".claude")


def _settings(path: str) -> Mapping[str, object]:
    try:
        with open(path, "rb") as f:
            data = json.loads(f.read())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def settings_files(env: Mapping[str, str], project: str) -> list[str]:
    """The settings that may move or turn off auto memory, highest priority first (the checked-in
    project settings never move it)."""
    return [
        "/etc/claude-code/managed-settings.json",
        os.path.join(project, ".claude", "settings.local.json"),
        os.path.join(config_dir(env), "settings.json"),
    ]


def _expand(d: str) -> str | None:
    if d.startswith(("~/", "~\\")):
        rest = os.path.normpath(d[2:] or ".")
        if rest in (".", "..") or rest.startswith(".." + os.sep):
            return None
        d = os.path.join(os.path.expanduser("~"), rest)
    d = os.path.normpath(d).rstrip("/\\")
    if not os.path.isabs(d) or len(d) < 3 or "\x00" in d:
        return None
    return unicodedata.normalize("NFC", d)


def git_root(cwd: str) -> str | None:
    """The main working copy's root for `cwd` (a linked worktree maps to its main repository)."""
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir"],
            capture_output=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = out.stdout.decode("utf-8", "replace").splitlines() if out.returncode == 0 else []
    if len(lines) != 2:
        return None
    top, common = lines
    if os.path.basename(common) == ".git":
        return os.path.dirname(common)  # the main working copy (same as top outside a worktree)
    return top


def enabled(env: Mapping[str, str], project: str) -> bool:
    if env.get("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "").strip().lower() in _TRUE:
        return False
    for path in settings_files(env, project):
        value = _settings(path).get("autoMemoryEnabled")
        if isinstance(value, bool):
            return value
    return True


def memory_dir(env: Mapping[str, str], cwd: str, root: str | None = None) -> str:
    """The auto-memory directory for a session started in `cwd` (`root`: its git root, if known)."""
    override = env.get("CLAUDE_COWORK_MEMORY_PATH_OVERRIDE")
    if override:
        d = _expand(override) if os.path.isabs(override) else None
        if d is not None:
            return d
    project = root or cwd
    for path in settings_files(env, project):
        value = _settings(path).get("autoMemoryDirectory")
        if isinstance(value, str) and value:
            d = _expand(value)
            if d is not None:
                return d
    key = env.get("CLAUDE_CODE_PROJECT_DIR_NAME") or sanitize(root or git_root(cwd) or cwd)
    return unicodedata.normalize("NFC", os.path.join(config_dir(env), "projects", key, "memory"))


def check_layout(memory: str, transcript_path: str | None) -> None:
    """Fail loudly when the install no longer looks like the pinned layout: the session's transcript
    sits in <config dir>/projects/<key>/, and a `memory` directory beside it that is not the one we
    computed means Claude Code moved its auto memory."""
    if not transcript_path:
        return
    beside = os.path.join(os.path.dirname(transcript_path), "memory")
    if os.path.isdir(beside) and os.path.realpath(beside) != os.path.realpath(memory):
        projects = os.path.dirname(os.path.dirname(transcript_path))
        if os.path.realpath(os.path.dirname(memory)).startswith(os.path.realpath(projects) + os.sep):
            raise LayoutError(f"auto memory found at {beside}, layout predicts {memory}")


def account(env: Mapping[str, str]) -> str | None:
    """The signed-in Claude account's id (an OAuth login), else None. Never reads anything else."""
    d = env.get("CLAUDE_CONFIG_DIR")
    path = os.path.join(d if d else os.path.expanduser("~"), ".claude.json")
    oauth = _settings(path).get("oauthAccount")
    uuid = oauth.get("accountUuid") if isinstance(oauth, dict) else None
    return uuid if isinstance(uuid, str) and uuid else None


def loaded_index(text: str) -> str:
    """The part of MEMORY.md that Claude Code puts in context at session start."""
    lines = text.strip().split("\n")[:INDEX_LINES]
    return "\n".join(lines)[:INDEX_CHARS]
