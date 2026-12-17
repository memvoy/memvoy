"""Erase and re-check Mem0's side copies in the history file (Mem0 gaps G3, executor only).

No database needed: the history file is a real Mem0 2.2.1 SQLite file. The entity table's erase runs
against Postgres in test_connectors_mem0_pgvector.py; here it is stubbed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from memvoy_connectors.testkit import CANARY
from memvoy_writers import mem0_side as w

mem0_main = pytest.importorskip("mem0.memory.main")
from mem0.memory.storage import SQLiteManager  # type: ignore[import-untyped]  # noqa: E402

MINE, OTHER, ACTED, FOREIGN, BOTS = (str(uuid.uuid4()) for _ in range(5))
ALICE = [{"user_id": "alice"}]


@pytest.fixture
def history(tmp_path) -> Iterator[tuple[str, SQLiteManager]]:
    path = str(tmp_path / "history.db")
    db = SQLiteManager(path)
    try:
        yield path, db
    finally:
        db.close()


def writer(path: str | None, monkeypatch: pytest.MonkeyPatch) -> w.Mem0SideWriter:
    out = w.Mem0SideWriter(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": path}, {"conninfo": "x"}
    )
    entities = w.SideResult(w.ENTITIES, "clean")
    monkeypatch.setattr(out, "_entities", lambda ids, subject, erase: entities)  # Postgres: see module doc
    return out


def scope(**filters: str) -> str:
    return str(mem0_main._build_session_scope(filters))


def fill(db: SQLiteManager) -> None:
    db.add_history(MINE, None, f"{CANARY} added", "ADD")
    db.add_history(MINE, f"{CANARY} added", None, "DELETE", is_deleted=1)  # Mem0's delete keeps the text
    db.add_history(OTHER, None, f"{CANARY} other", "ADD")
    db.add_history(ACTED, None, f"{CANARY} said by alice", "ADD", actor_id="alice")  # attributed_to her
    db.add_history(FOREIGN, None, f"{CANARY} another collection", "ADD")  # a shared history file
    db.add_history(BOTS, None, f"{CANARY} said by the bot", "ADD", actor_id="bot")  # another user's row
    for filters in (
        {"user_id": "alice"},
        {"user_id": "alice", "agent_id": "bot", "run_id": "r1"},
        {"user_id": "a&b=c%d", "agent_id": "x"},
        {"user_id": "malice"},  # ends like alice: not hers
        {"agent_id": "user_id=alice"},  # a value that looks like her item, escaped by Mem0
        {"user_id": "alice-2"},
        {"agent_id": "bot"},
    ):
        db.save_messages([{"role": "user", "content": f"{CANARY} hi"}], scope(**filters))


def rows(path: str, table: str) -> list[tuple[Any, ...]]:
    import sqlite3

    with sqlite3.connect(path) as conn:
        key = "memory_id" if table == "history" else "session_scope"
        return conn.execute(f"SELECT {key} FROM {table} ORDER BY {key}").fetchall()


def test_erase_then_probe_removes_only_the_subjects_rows(history, monkeypatch):
    path, db = history
    fill(db)
    c = writer(path, monkeypatch)
    subject = [{"user_id": "alice", "agent_id": "bot"}, {"user_id": "a&b=c%d"}]
    before = c.probe([MINE, OTHER.upper()], subject)
    assert before[w.HISTORY] == w.SideResult(w.HISTORY, "remaining", 4)  # MINE x2, OTHER, ACTED
    assert before[w.MESSAGES] == w.SideResult(w.MESSAGES, "remaining", 2)  # alice+bot+r1, a&b=c%d+x
    got = c.erase([MINE, OTHER.upper()], subject, purge_history=True)
    assert got == {
        w.ENTITIES: w.SideResult(w.ENTITIES, "clean"),
        w.HISTORY: w.SideResult(w.HISTORY, "erased", 4),
        w.MESSAGES: w.SideResult(w.MESSAGES, "erased", 2),
    }
    # only user_id values match actor_id: the bot's row for another user stays
    assert sorted(rows(path, "history")) == sorted([(FOREIGN,), (BOTS,)])
    assert sorted(r[0] for r in rows(path, "messages")) == sorted(
        [
            scope(user_id="alice"),
            scope(user_id="malice"),
            scope(agent_id="user_id=alice"),
            scope(user_id="alice-2"),
            scope(agent_id="bot"),
        ]
    )
    after = c.probe([MINE, OTHER], subject)
    assert {s: r.status for s, r in after.items()} == dict.fromkeys(w.SIDES, "clean")
    again = c.erase([MINE, OTHER], subject, purge_history=True)  # resumable: a second run is harmless
    assert again[w.HISTORY].rows == 0 and again[w.MESSAGES].rows == 0
    assert CANARY not in repr(got) + repr(after) and MINE not in repr(got)


@pytest.mark.parametrize(
    ("subject", "left"),
    [
        ([{"agent_id": "bot", "run_id": "r1"}], 6),  # every key must match: not the agent-only scope
        ([{"agent_id": "bot"}], 5),  # both of the agent's sessions
        ([{"run_id": "r1"}, {"user_id": "malice"}], 5),
        ([{"agent_id": "user_id=alice"}], 6),  # an escaped look-alike value is still a whole item
        ([{"user_id": "bot"}], 7),  # a value under another key
    ],
)
def test_a_scope_matches_messages_carrying_all_its_keys(history, monkeypatch, subject, left):
    path, db = history
    fill(db)
    writer(path, monkeypatch).erase([], subject, purge_history=False)
    assert len(rows(path, "messages")) == left


def test_history_is_kept_without_purge_history_and_probe_writes_nothing(history, monkeypatch):
    path, db = history
    fill(db)
    c = writer(path, monkeypatch)
    mtime = os.stat(path).st_mtime_ns
    assert c.probe([MINE], ALICE)[w.HISTORY].rows == 3  # MINE x2, ACTED
    assert os.stat(path).st_mtime_ns == mtime  # probe opens the file read-only
    got = c.erase([MINE], ALICE, purge_history=False)
    assert got[w.HISTORY] == w.SideResult(w.HISTORY, "kept", 3)
    assert got[w.MESSAGES].status == "erased"
    assert c.probe([MINE], [])[w.HISTORY] == w.SideResult(w.HISTORY, "remaining", 2)
    assert os.stat(path).st_mtime_ns != mtime and len(rows(path, "history")) == 6


def test_without_a_subject_scope_messages_are_kept_not_clean(history, monkeypatch):
    path, db = history
    fill(db)
    c = writer(path, monkeypatch)
    assert c.erase([], [], purge_history=True) == {
        w.ENTITIES: w.SideResult(w.ENTITIES, "clean"),
        w.HISTORY: w.SideResult(w.HISTORY, "erased", 0),
        w.MESSAGES: w.SideResult(w.MESSAGES, "kept"),
    }
    assert c.probe([MINE], [])[w.MESSAGES].status == "kept"
    assert len(rows(path, "history")) == 6 and len(rows(path, "messages")) == 7


def test_unverifiable_history_files_are_never_clean(tmp_path, monkeypatch):
    assert {
        r.status for s, r in writer(None, monkeypatch).probe([MINE], ALICE).items() if s != w.ENTITIES
    } == {"unconfigured"}
    missing = writer(str(tmp_path / "gone.db"), monkeypatch).erase([MINE], ALICE, purge_history=True)
    assert missing[w.HISTORY] == w.SideResult(w.HISTORY, "error", error_class="SideStoreMissing")
    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    assert writer(str(empty), monkeypatch).probe([MINE], ALICE)[w.MESSAGES].status == "absent"
    import sqlite3

    odd = tmp_path / "odd.db"
    with sqlite3.connect(odd) as conn:
        conn.execute("CREATE TABLE history (id TEXT, body TEXT)")
    got = writer(str(odd), monkeypatch).erase([MINE], ALICE, purge_history=True)
    assert got[w.HISTORY] == w.SideResult(w.HISTORY, "error", error_class="SideSchemaUnknown")
    old = tmp_path / "old.db"  # the pinned columns but no actor_id: subject rows cannot be selected
    with sqlite3.connect(old) as conn:
        conn.execute("CREATE TABLE history (id, memory_id, old_memory, new_memory, created_at, updated_at)")
    no_actor = writer(str(old), monkeypatch)
    assert no_actor.probe([MINE], ALICE)[w.HISTORY].error_class == "SideSchemaUnknown"
    assert no_actor.probe([MINE], [])[w.HISTORY].status == "clean"
    with pytest.raises(ValueError, match="absolute"):
        writer("relative.db", monkeypatch).probe([MINE], [])


def test_a_read_only_history_file_fails_the_erase(history, monkeypatch):
    path, db = history
    fill(db)
    db.close()
    os.chmod(path, 0o444)  # as on the data plane's read-only mount
    got = writer(path, monkeypatch).erase([MINE], ALICE, purge_history=True)
    assert {got[w.HISTORY].status, got[w.MESSAGES].status} == {"error"}
    assert got[w.HISTORY].error_class == "OperationalError"
    assert len(rows(path, "history")) == 6


@pytest.mark.parametrize("bad", ["entity:" + MINE, "history:1", "not-a-uuid", "", 7])
def test_memory_ids_must_be_plain_uuids(bad, monkeypatch):
    with pytest.raises(ValueError, match="UUIDs"):
        writer(None, monkeypatch).probe([bad], [])  # type: ignore[list-item]


@pytest.mark.parametrize("bad", [{}, {"user_id": ""}, {"actor_id": "alice"}, {"user_id": 7}, "alice"])
def test_scopes_must_be_non_empty_dicts_over_mem0_keys(bad, monkeypatch):
    with pytest.raises(ValueError, match="scopes"):
        writer(None, monkeypatch).probe([], [bad])  # type: ignore[list-item]


class FakeConn:
    closed = False

    def __init__(self, read_only: str) -> None:
        self.setting = read_only
        self.closed_by_writer = False

    def execute(self, query: str) -> FakeConn:
        assert "default_transaction_read_only" in query  # the only statement before the check
        return self

    def fetchone(self) -> tuple[str]:
        return (self.setting,)

    def rollback(self) -> None:
        pass

    def close(self) -> None:
        self.closed_by_writer = True


def test_a_read_only_credential_is_refused_before_any_write(history, monkeypatch):
    import psycopg

    path, db = history
    fill(db)
    conn = FakeConn("on")
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: conn)
    c = w.Mem0SideWriter(
        {"host": "db", "collection_name": "memories", "history_db_path": path}, {"conninfo": "x"}
    )
    with pytest.raises(w.ReadOnlyCredential):
        c.erase([MINE], ALICE, purge_history=True)
    assert conn.closed_by_writer
    assert len(rows(path, "history")) == 6 and len(rows(path, "messages")) == 7  # nothing touched
    with pytest.raises(ValueError, match="conninfo"):
        w.Mem0SideWriter({"host": "db", "collection_name": "m"}, {}).erase([MINE], [], purge_history=True)


def test_the_data_plane_never_imports_the_writers():
    code = (
        "import sys, memvoy, memvoy_connectors\n"
        "for name in ('mem0_pgvector', 'mem0_platform', 'git'): memvoy_connectors.load(name)\n"
        "assert not [m for m in sys.modules if m.startswith('memvoy_writers')], 'writer imported'\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
    package = os.path.dirname(os.path.dirname(w.__file__))
    for root in ("memvoy", "memvoy_connectors"):
        for folder, _, files in os.walk(os.path.join(package, root)):
            for name in files:
                if name.endswith(".py"):
                    with open(os.path.join(folder, name), encoding="utf-8") as f:
                        assert not re.search(r"^\s*(from|import) memvoy_writers", f.read(), re.M), name
