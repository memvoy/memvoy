"""CI guard: Memvoy never writes to a customer's memory store (DECISIONS 2026-12-18, ask 5dde7e4f; plan and
prove S2).

A static check over the shipped Python packages (tests and the connector testkit are not shipped code):
- No write SQL (INSERT, UPDATE ... SET, DELETE FROM, DROP, TRUNCATE, ALTER, CREATE, GRANT) in any string
  outside `memvoy_export`, which holds the statements the customer runs and never runs them.
- The connectors (the data plane): no Mem0 SDK import (its client can write; connectors read the
  database or the read-only HTTP client), SQLite opened only with `uri=True` and `mode=ro`, no
  `read_only = False`, no HTTP
  write method, git only through read subcommands on Memvoy's own mirror, and the hosted client's route
  allowlist holds only reads.
- `memvoy_export` imports no database, HTTP or process module and calls nothing that connects.
The SDK wrapper (`memvoy.mem0`) is exempt from the Mem0-call rule: it passes the agent's own calls
through, in the agent's process.

`test_the_lint_catches_planted_writes` plants each kind of write and checks that the lint fails.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ("memvoy", "memvoy_connectors", "memvoy_export")
NOT_SHIPPED = ("memvoy_connectors/testkit",)
TEMPLATES = "memvoy_export"
DATA_PLANE = "memvoy_connectors"

WRITE_SQL = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+[\w.\"{}]+\s+SET|DELETE\s+FROM|DROP\s+(TABLE|INDEX|SCHEMA|DATABASE|ROLE)"
    r"|TRUNCATE\s+(TABLE\b|ONLY\b|[\w.\"{}]+\s*($|;|\b(RESTART|CONTINUE|CASCADE|RESTRICT)\b))"
    r"|ALTER\s+(TABLE|ROLE|DATABASE)|CREATE\s+(TABLE|INDEX|ROLE|SCHEMA|DATABASE)"
    r"|GRANT\s+\w+\s+ON|UPSERT\b|MERGE\s+INTO|COPY\s+[\w\"{]+\s+FROM)",
    re.IGNORECASE,
)
HTTP_WRITES = {"PUT", "PATCH", "DELETE"}
GIT_READS = {
    # On Memvoy's own bare mirror only: init and config set it up, fetch fills it. Nothing reaches the
    # customer's remote but fetch and ls-remote.
    "init",
    "config",
    "fetch",
    "ls-remote",
    "rev-parse",
    "log",
    "cat-file",
    "ls-tree",
    "diff-tree",
    "rev-list",
    "merge-base",
}
EXPORT_IMPORTS_ALLOWED = {
    "__future__",
    "collections",
    "collections.abc",
    "typing",
    "pprint",
    "datetime",
    "memvoy_connectors.mem0_probe",
    "memvoy_export",
}


def _files(root: Path) -> Iterator[tuple[str, Path]]:
    for package in SHIPPED:
        for path in sorted((root / package).rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if not any(rel.startswith(n + "/") for n in NOT_SHIPPED):
                yield rel, path


def _docstrings(tree: ast.AST) -> set[int]:
    out: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                out.add(id(body[0].value))
    return out


def _strings(tree: ast.AST) -> Iterator[tuple[int, str]]:
    """Every string literal outside docstrings, f-strings joined with their placeholders as `{}`."""
    skip = _docstrings(tree)
    inner: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                inner.add(id(value))
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    parts.append(value.value)
                else:
                    parts.append("{}")
            yield node.lineno, "".join(parts)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in skip
            and id(node) not in inner
        ):
            yield node.lineno, node.value


def _imports(tree: ast.AST) -> Iterator[tuple[int, str]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            yield node.lineno, base


def _sqlite_writable(call: ast.Call) -> bool:
    """A `sqlite3.connect` that does not open its database read-only: it needs `uri=True` and a
    "mode=ro" literal in its database argument (a plain path opens read-write)."""
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr == "connect"):
        return False
    if not (isinstance(func.value, ast.Name) and func.value.id == "sqlite3"):
        return False
    uri = any(
        k.arg == "uri" and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords
    )
    target = (
        call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "database"), None)
    )
    read_only = target is not None and any(
        isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(r"mode=ro\b", n.value)
        for n in ast.walk(target)
    )
    return not (uri and read_only)


def _http_write(call: ast.Call) -> bool:
    """A request call whose method (first argument or `method=`) is a write."""
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    if name not in {"_request", "request", "Request", "_send", "urlopen"}:
        return False
    methods = [a for a in call.args[:1]] + [k.value for k in call.keywords if k.arg == "method"]
    return any(isinstance(m, ast.Constant) and str(m.value).upper() in HTTP_WRITES for m in methods)


def violations(root: Path = ROOT) -> list[str]:
    out: list[str] = []
    for rel, path in _files(root):
        tree = ast.parse(path.read_text(encoding="utf-8"), rel)
        templates = rel.startswith(TEMPLATES + "/")
        data_plane = rel.startswith(DATA_PLANE + "/")
        strings = list(_strings(tree))
        if not templates:
            out += [f"{rel}:{line}: write SQL" for line, text in strings if WRITE_SQL.search(text)]
        if data_plane:
            for line, name in _imports(tree):
                if name == "mem0" or name.startswith("mem0."):
                    out.append(f"{rel}:{line}: imports the Mem0 SDK")
            for line, text in strings:
                if re.search(r"mode=(?!ro\b)", text):
                    out.append(f"{rel}:{line}: SQLite opened for writing")
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Attribute) and t.attr == "read_only" for t in node.targets)
                    and not (isinstance(node.value, ast.Constant) and node.value.value is True)
                ):
                    out.append(f"{rel}:{node.lineno}: read_only not set to True")
                if isinstance(node, ast.Call) and _sqlite_writable(node):
                    out.append(f"{rel}:{node.lineno}: SQLite opened without uri=True and mode=ro")
                if isinstance(node, ast.Call) and _http_write(node):
                    out.append(f"{rel}:{node.lineno}: HTTP write method")
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "_git"
                    and node.args
                    and not (isinstance(node.args[0], ast.Constant) and node.args[0].value in GIT_READS)
                ):
                    out.append(f"{rel}:{node.lineno}: git subcommand outside the read list")
        if templates:
            for line, name in _imports(tree):
                if name not in EXPORT_IMPORTS_ALLOWED:
                    out.append(f"{rel}:{line}: export templates import {name}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                    if name in {
                        "connect",
                        "execute",
                        "executemany",
                        "executescript",
                        "urlopen",
                        "run",
                        "Popen",
                    }:
                        out.append(f"{rel}:{node.lineno}: export templates call {name}")
    return out


def test_shipped_code_never_writes_to_a_store():
    assert violations() == []


def test_the_hosted_client_allows_only_read_routes():
    from memvoy_connectors import mem0_platform_api as api

    routes = {(method, rx.pattern) for method, rx in api._READ_ROUTES}
    assert {m for m, _ in routes} <= {"GET", "POST"}
    assert {p for m, p in routes if m == "POST"} == {"/v3/memories/"}  # the list route, a read


def test_the_writers_are_gone():
    assert not list((ROOT / "memvoy_writers").rglob("*.py"))  # a stale __pycache__ is not code
    assert "memvoy_writers" not in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


PLANTS = {
    "memvoy_connectors/planted_sql.py": 'Q = "DELETE FROM memories WHERE id = %s"\n',
    "memvoy_connectors/planted_fsql.py": 'def q(t):\n    return f"UPDATE {t} SET payload = %s"\n',
    "memvoy/planted_sdk_sql.py": 'Q = "insert into memories (id) values (1)"\n',
    "memvoy_connectors/planted_mem0.py": "from mem0 import Memory\n",
    "memvoy_connectors/planted_sqlite.py": 'U = "file:x.db?mode=rw"\n',
    "memvoy_connectors/planted_http.py": 'def f(self):\n    self._request("DELETE", "/v1/memories/x/")\n',
    "memvoy_connectors/planted_urllib.py": 'import urllib.request as u\nR = u.Request("x", method="put")\n',
    "memvoy_connectors/planted_plain_sqlite.py": "import sqlite3\n\nC = sqlite3.connect('x.db')\n",
    "memvoy_connectors/planted_ro.py": "def f(conn):\n    conn.read_only = False\n",
    "memvoy_connectors/planted_git.py": 'def f(self):\n    self._git("push", "origin")\n',
    "memvoy_export/planted_exec.py": "import psycopg\n\ndef f(conn):\n    conn.execute('x')\n",
}


def test_the_lint_catches_planted_writes(tmp_path):
    for package in SHIPPED:
        (tmp_path / package).mkdir()
    (tmp_path / "memvoy_export" / "ok.py").write_text(
        '"""DELETE FROM in a docstring is fine."""\nQ = "DELETE FROM t"\n'
    )
    for rel, code in PLANTS.items():
        (tmp_path / rel).write_text(code)
    found = violations(tmp_path)
    for rel in PLANTS:
        assert any(v.startswith(rel + ":") for v in found), rel
    assert not any(v.startswith("memvoy_export/ok.py") for v in found)
    assert len(found) == len(PLANTS) + 1  # planted_exec: the import and the call
