"""Which repository files Claude Code loads into context at session start.

Follows https://code.claude.com/docs/en/memory ("How CLAUDE.md files load", rules, AGENTS.md, imports):

- in the working directory and each parent up to the repository root: CLAUDE.md, .claude/CLAUDE.md,
  .claude/rules/**/*.md without `paths` frontmatter, then CLAUDE.local.md;
- AGENTS.md and .claude/AGENTS.md in the same directories, per the "Project instructions" setting
  (default: only when no CLAUDE.md, .claude/CLAUDE.md or CLAUDE.local.md exists in the working
  directory or any parent);
- `@path` imports in those files, up to four hops, relative to the importing file, outside code spans
  and fenced blocks.

Only real loads count: a file_load that never happened is a false read in the audit trail. When in
doubt a file is left out. That covers imports and symlinked rules that resolve outside the working
directory (Claude Code asks before loading those), symlinked rule directories, the
`claudeMdExcludes` and `--setting-sources` settings, and files Claude Code loads later (subdirectory
CLAUDE.md, path-scoped rules).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable

IMPORT_HOPS = 4
MAX_RULES = 1000
MAX_SETTINGS = 1 << 20
CLAUDE_NAMES = ("CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md")
AGENTS_NAMES = ("AGENTS.md", ".claude/AGENTS.md")
DEFAULT_MODE = "claude-md-or-agents-md"
MODES = frozenset({DEFAULT_MODE, "claude-md-and-agents-md", "claude-md", "managed-only"})
PLUGIN_IDS = ("cc-plugin-agents-md@builtin", "agents-md@builtin")
MANAGED_SETTINGS = (
    "/etc/claude-code/managed-settings.json",
    "/Library/Application Support/ClaudeCode/managed-settings.json",
)

_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
_SPAN = re.compile(r"(`+).*?\1")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_IMPORT = re.compile(r"(?:^|(?<=\s))@((?:[^\s\\]|\\ )+)")
_PATHS_KEY = re.compile(r"paths\s*:")


def _inside(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip(os.sep) + os.sep)


def _mode_in(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            settings = json.loads(f.read(MAX_SETTINGS))
        configs = settings["pluginConfigs"]
    except (OSError, ValueError, TypeError, KeyError):
        return None
    for plugin in PLUGIN_IDS:
        try:
            mode = configs[plugin]["options"]["instructionFiles"]
        except (TypeError, KeyError):
            continue
        if mode in MODES:
            return str(mode)
    return None


def instruction_mode() -> str:
    """The "Project instructions" setting: managed settings win over the user's settings.json."""
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude")
    for path in (*MANAGED_SETTINGS, os.path.join(config_dir, "settings.json")):
        mode = _mode_in(path)
        if mode is not None:
            return mode
    return DEFAULT_MODE


def imports(text: str) -> list[str]:
    """`@path` imports in file order: outside HTML comments, code spans and fenced blocks."""
    out: list[str] = []
    fence = ""
    for line in _COMMENT.sub("", text).splitlines():
        m = _FENCE.match(line)
        if fence:
            closes = m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence)
            if closes and m and not line[m.end() :].strip():
                fence = ""
            continue
        if m:
            fence = m.group(1)
            continue
        for imp in _IMPORT.finditer(_SPAN.sub(" ", line)):
            path = imp.group(1).replace("\\ ", " ")
            if path[0] not in "\"'":  # a quoted path is not imported
                out.append(path)
    return out


def _path_scoped(text: str) -> bool:
    """A rule with `paths` frontmatter loads only when Claude works on a matching file."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return False
    for line in lines[1:]:
        if line.strip() == "---":
            return False
        if _PATHS_KEY.match(line):
            return True
    return False


def _rules(directory: str) -> list[str]:
    base = os.path.join(directory, ".claude", "rules")
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base):  # symlinked directories are not followed
        dirnames.sort()
        found.extend(os.path.join(dirpath, n) for n in sorted(filenames) if n.endswith(".md"))
        if len(found) >= MAX_RULES:
            break
    return found[:MAX_RULES]


def _has_claude_md(directory: str) -> bool:
    return any(os.path.isfile(os.path.join(directory, n)) for n in CLAUDE_NAMES)


def _claude_md_above(cwd: str) -> bool:
    """A CLAUDE.md in cwd or any parent, the filesystem root excepted (Claude Code skips it)."""
    here = cwd
    while os.path.dirname(here) != here:
        if _has_claude_md(here):
            return True
        here = os.path.dirname(here)
    return False


def launch_files(
    root: str, cwd: str, read: Callable[[str], bytes | None], mode: str | None = None
) -> list[str]:
    """Repo-relative POSIX paths of the files loaded at start, in load order, each once.

    `root` is the real repository root; `read` returns a file's bytes or None (missing, too large).
    """
    here = os.path.realpath(cwd)
    if not _inside(here, root):
        return []
    mode = mode or instruction_mode()
    if mode == "managed-only":
        return []
    dirs = [here]
    while dirs[-1] != root:
        dirs.append(os.path.dirname(dirs[-1]))
    with_agents = mode == "claude-md-and-agents-md" or (mode == DEFAULT_MODE and not _claude_md_above(here))

    out: list[str] = []
    seen: set[str] = set()

    def add(path: str, hops: int, external_ok: bool) -> None:
        real = os.path.realpath(path)
        if not _inside(real, root) or (not external_ok and not _inside(real, here)):
            return
        rel = os.path.relpath(real, root).replace(os.sep, "/")
        if rel in seen or not os.path.isfile(real):
            return
        data = read(real)
        if data is None:
            return
        seen.add(rel)
        out.append(rel)
        if hops >= IMPORT_HOPS:
            return
        for imp in imports(data.decode("utf-8", "replace")):
            target = os.path.expanduser(imp)
            add(os.path.join(os.path.dirname(path), target), hops + 1, False)

    for d in reversed(dirs):  # the repository root first, the working directory last
        add(os.path.join(d, "CLAUDE.md"), 0, True)
        add(os.path.join(d, ".claude", "CLAUDE.md"), 0, True)
        for rule in _rules(d):
            data = read(rule)
            if data is not None and not _path_scoped(data.decode("utf-8", "replace")):
                # a symlinked rule resolving outside cwd is an external import
                add(rule, 0, os.path.realpath(rule) == os.path.abspath(rule))
        add(os.path.join(d, "CLAUDE.local.md"), 0, True)
        if with_agents:
            for name in AGENTS_NAMES:
                add(os.path.join(d, name), 0, True)
    return out
