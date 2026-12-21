"""Read-only probes of Mem0's side copies in the history file, and the export statements that remove what
they count (plan and prove S2; Mem0 gaps G3).

No database needed: the history file is a real Mem0 2.2.1 SQLite file. The entity table's probe runs
against Postgres in test_connectors_mem0_pgvector.py. The export statements are run here by the test
itself, standing in for the customer's script: Memvoy never runs them.
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

import pytest

from memvoy_connectors import mem0_probe as p
from memvoy_connectors.testkit import CANARY
from memvoy_export import mem0_pgvector as export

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
    with sqlite3.connect(path) as conn:
        key = "memory_id" if table == "history" else "session_scope"
        return conn.execute(f"SELECT {key} FROM {table} ORDER BY {key}").fetchall()


def probe(
    path: str | None, ids: Sequence[str], subject: Sequence[Mapping[str, str]]
) -> dict[str, p.SideProbe]:
    i, s = p.memory_ids(ids), p.subject_scopes(subject)
    return {
        side: p.guard(side, lambda side=side: p.probe_file(path, side, i, s))
        for side in ("history", "messages")
    }


def customer_runs(path: str, ids: Sequence[str], subject: Sequence[Mapping[str, str]]) -> None:
    """What the customer's export script does to the history file (S3 wraps these statements)."""
    i, s = p.memory_ids(ids), p.subject_scopes(subject)
    with sqlite3.connect(path) as conn:
        for statement, params in export.history_deletes(i, s) + export.messages_deletes(s):
            conn.execute(statement, params)


def test_the_probe_counts_exactly_what_the_export_removes(history):
    path, db = history
    fill(db)
    subject = [{"user_id": "alice", "agent_id": "bot"}, {"user_id": "a&b=c%d"}]
    mtime = os.stat(path).st_mtime_ns
    before = probe(path, [MINE, OTHER.upper()], subject)
    assert before["history"] == p.SideProbe("history", "remaining", 4)  # MINE x2, OTHER, ACTED
    assert before["messages"] == p.SideProbe("messages", "remaining", 2)  # alice+bot+r1, a&b=c%d+x
    assert os.stat(path).st_mtime_ns == mtime  # the probe opens the file read-only
    customer_runs(path, [MINE, OTHER.upper()], subject)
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
    after = probe(path, [MINE, OTHER], subject)
    assert {s: r.status for s, r in after.items()} == {"history": "clean", "messages": "clean"}
    assert CANARY not in repr(before) + repr(after) and MINE not in repr(before)


@pytest.mark.parametrize(
    ("subject", "selected"),
    [
        ([{"agent_id": "bot", "run_id": "r1"}], 1),  # every key must match: not the agent-only scope
        ([{"agent_id": "bot"}], 2),  # both of the agent's sessions
        ([{"run_id": "r1"}, {"user_id": "malice"}], 2),
        ([{"agent_id": "user_id=alice"}], 1),  # an escaped look-alike value is still a whole item
        ([{"user_id": "bot"}], 0),  # a value under another key
    ],
)
def test_a_scope_matches_messages_carrying_all_its_keys(history, subject, selected):
    path, db = history
    fill(db)
    assert probe(path, [], subject)["messages"].rows == selected
    customer_runs(path, [], subject)
    assert len(rows(path, "messages")) == 7 - selected


def test_without_a_subject_scope_messages_are_not_checkable(history):
    path, db = history
    fill(db)
    got = probe(path, [MINE], [])
    assert got["messages"].status == "not_checkable" and got["history"].rows == 2
    assert export.messages_deletes([]) == []  # and nothing to export


def test_unverifiable_history_files_are_never_clean(tmp_path):
    assert {r.status for r in probe(None, [MINE], ALICE).values()} == {"unconfigured"}
    missing = probe(str(tmp_path / "gone.db"), [MINE], ALICE)
    assert missing["history"] == p.SideProbe("history", "error", error_class="SideStoreMissing")
    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    assert probe(str(empty), [MINE], ALICE)["messages"].status == "absent"
    odd = tmp_path / "odd.db"
    with sqlite3.connect(odd) as conn:
        conn.execute("CREATE TABLE history (id TEXT, body TEXT)")
    assert probe(str(odd), [MINE], ALICE)["history"].error_class == "SideSchemaUnknown"
    old = tmp_path / "old.db"  # the pinned columns but no actor_id: subject rows cannot be selected
    with sqlite3.connect(old) as conn:
        conn.execute("CREATE TABLE history (id, memory_id, old_memory, new_memory, created_at, updated_at)")
    assert probe(str(old), [MINE], ALICE)["history"].error_class == "SideSchemaUnknown"
    assert probe(str(old), [MINE], [])["history"].status == "clean"


def test_a_read_only_history_file_is_probed(history):
    path, db = history
    fill(db)
    db.close()
    os.chmod(path, 0o444)  # as on the data plane's read-only mount
    assert probe(path, [MINE], ALICE)["history"] == p.SideProbe("history", "remaining", 3)


@pytest.mark.parametrize("bad", ["entity:" + MINE, "history:1", "not-a-uuid", "", 7])
def test_memory_ids_must_be_plain_uuids(bad):
    with pytest.raises(ValueError, match="UUIDs"):
        p.memory_ids([bad])  # type: ignore[list-item]


@pytest.mark.parametrize("bad", [{}, {"user_id": ""}, {"actor_id": "alice"}, {"user_id": 7}, "alice"])
def test_scopes_must_be_non_empty_dicts_over_mem0_keys(bad):
    with pytest.raises(ValueError, match="scopes"):
        p.subject_scopes([bad])  # type: ignore[list-item]


def test_the_connectors_probe_without_writing(tmp_path, history):
    from test_sdk_mem0 import HASHER

    import memvoy_connectors

    path, db = history
    fill(db)
    pg = memvoy_connectors.load("mem0_pgvector")(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": path},
        {"conninfo": "x"},
        HASHER,
    )
    pg._probe_entities = lambda ids, subject: p.SideProbe("entities", "clean")  # type: ignore[method-assign]
    got = pg.probe([MINE], ALICE)
    assert {s: r.status for s, r in got.items()} == {
        "entities": "clean",
        "history": "remaining",
        "messages": "remaining",
    }
    with pytest.raises(ValueError, match="scopes"):
        pg.probe([MINE], [{}])
    hosted = memvoy_connectors.load("mem0_platform")({"project_id": "p"}, {"api_key": "x"}, HASHER)
    assert {r.status for r in hosted.probe([MINE], ALICE).values()} == {"not_checkable"}
    assert not any(c.checked for c in hosted.side_copies())


# ---- old text by hash: plan export without a version ref (task 54ea11b3) -------------------------------


def test_find_version_reads_the_history_file_read_only(history, tmp_path):
    """mem0_pgvector.find_version: the newest history text `match` accepts, new_memory then old_memory,
    so a deleted memory's last text (kept in its DELETE row's old_memory) is found for a recreate."""
    from test_sdk_mem0 import HASHER

    import memvoy_connectors

    path, db = history
    db.add_history(MINE, None, f"{CANARY} v1", "ADD")
    db.add_history(MINE, f"{CANARY} v1", f"{CANARY} v2", "UPDATE")
    db.add_history(MINE, f"{CANARY} v2", None, "DELETE", is_deleted=1)
    db.add_history(OTHER, None, f"{CANARY} other", "ADD")
    mtime = os.stat(path).st_mtime_ns
    load = memvoy_connectors.load("mem0_pgvector")
    pg = load(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": path},
        {"conninfo": "x"},
        HASHER,
    )
    got = pg.find_version(MINE, lambda t: t == f"{CANARY} v2")
    assert got is not None and got.text == f"{CANARY} v2" and got.native_version_ref is None
    assert pg.find_version(MINE, lambda t: t == f"{CANARY} v1").text == f"{CANARY} v1"
    assert pg.find_version(MINE, lambda t: t == f"{CANARY} other") is None  # another memory's text
    assert pg.find_version(str(uuid.uuid4()), lambda t: True) is None
    assert os.stat(path).st_mtime_ns == mtime  # opened read-only
    # Only the old_memory of a DELETE row left (history began late): still found.
    with sqlite3.connect(path) as conn:
        conn.execute("DELETE FROM history WHERE memory_id = ? AND event != 'DELETE'", [MINE])
    assert pg.find_version(MINE, lambda t: t == f"{CANARY} v2").text == f"{CANARY} v2"
    no_file = load({"host": "db.invalid", "collection_name": "memories"}, {"conninfo": "x"}, HASHER)
    assert no_file.find_version(MINE, lambda t: True) is None
    missing = str(tmp_path / "gone.db")
    gone = load(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": missing},
        {"conninfo": "x"},
        HASHER,
    )
    assert gone.find_version(MINE, lambda t: True) is None
    assert CANARY not in repr(got)


def test_find_version_orders_rows_as_mem0_writes_them(history):
    """Mem0 2.2.1 writes every history row of a memory with the memory's created_at; only updated_at is
    the event time (NULL on ADD). Newest first is therefore (created_at, updated_at), not the random id:
    the ids here sort against the truth, so an id tie-break would return v1 and its stamp and actor."""
    from test_sdk_mem0 import HASHER

    import memvoy_connectors

    path, db = history
    born = "2026-12-01T10:00:00.000000-08:00"
    rows = [  # (id, old, new, event, updated_at, actor), ids descending as the events ascend
        ("ffffffff-0000-4000-8000-000000000000", None, f"{CANARY} v1", "ADD", None, "a1"),
        (
            "88888888-0000-4000-8000-000000000000",
            f"{CANARY} v1",
            f"{CANARY} v2",
            "UPDATE",
            "2026-12-02T09:00:00.000000-08:00",
            "a2",
        ),
        (
            "11111111-0000-4000-8000-000000000000",
            f"{CANARY} v2",
            f"{CANARY} v3",
            "UPDATE",
            "2026-12-03T09:00:00.000000-08:00",
            "a3",
        ),
    ]
    with sqlite3.connect(path) as conn:
        conn.executemany(
            "INSERT INTO history (id, memory_id, old_memory, new_memory, event, created_at, updated_at, "
            "is_deleted, actor_id) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
            [(i, MINE, old, new, ev, born, up, actor) for i, old, new, ev, up, actor in rows],
        )
    load = memvoy_connectors.load("mem0_pgvector")
    pg = load(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": path},
        {"conninfo": "x"},
        HASHER,
    )
    newest = pg.find_version(MINE, lambda t: True)
    assert newest is not None and newest.text == f"{CANARY} v3"
    assert newest.store_ts == rows[2][4] and newest.store_author == "a3"
    # v2 is the new_memory of the middle row and the old_memory of the newest: the newest row wins.
    v2 = pg.find_version(MINE, lambda t: t == f"{CANARY} v2")
    assert v2 is not None and v2.store_ts == rows[2][4] and v2.store_author == "a3"
    v1 = pg.find_version(MINE, lambda t: t == f"{CANARY} v1")
    assert v1 is not None and v1.store_author == "a2"  # UPDATE v1->v2 (old_memory) is newer than the ADD
    # A delete in Mem0's shape (same created_at, new_memory None) puts the last text first.
    db.add_history(
        MINE,
        f"{CANARY} v3",
        None,
        "DELETE",
        created_at=born,
        updated_at="2026-12-04T09:00:00.000000-08:00",
        is_deleted=1,
        actor_id="a4",
    )
    gone = pg.find_version(MINE, lambda t: True)
    assert gone is not None and gone.text == f"{CANARY} v3" and gone.store_author == "a4"


# ---- subject values: verify by hashed subject scope (plan and prove PP4b) ------------------------------


def values(path: str | None, **bounds: int) -> dict[str, p.SideValues]:
    return {
        side: p.guard_values(side, lambda side=side: p.file_values(path, side, **bounds))
        for side in ("history", "messages")
    }


def test_file_values_list_every_value_the_selections_compare(history):
    path, db = history
    fill(db)
    mtime = os.stat(path).st_mtime_ns
    got = values(path)
    assert got["history"] == p.SideValues("history", "ok", {"user_id": frozenset({"alice", "bot"})}, rows=6)
    assert got["messages"].status == "ok" and got["messages"].rows == 7
    assert got["messages"].values == {  # unescaped, as _scope_match re-escapes them
        "user_id": frozenset({"alice", "a&b=c%d", "malice", "alice-2"}),
        "agent_id": frozenset({"bot", "x", "user_id=alice"}),
        "run_id": frozenset({"r1"}),
    }
    assert os.stat(path).st_mtime_ns == mtime  # read-only
    assert "alice" not in repr(got) and CANARY not in repr(got)


def test_resolved_values_probe_exactly_like_the_typed_subject(history):
    """A subject rebuilt from the listed values selects the same rows as the subject typed."""
    path, db = history
    fill(db)
    got = values(path)
    typed = [{"user_id": "alice", "agent_id": "bot"}, {"user_id": "a&b=c%d"}]
    for side in ("history", "messages"):
        keys = p.SIDE_KEYS[side]
        listed = got[side].values
        resolved = [
            {k: v for k, v in scope.items() if k in keys}
            for scope in typed
            if any(k in keys for k in scope)
            and all(scope[k] in listed.get(k, ()) for k in scope if k in keys)
        ]
        assert probe(path, [], resolved)[side] == probe(path, [], typed)[side], side
    customer_runs(path, [], typed)
    after = values(path)
    assert after["history"].values == {"user_id": frozenset({"bot"})}  # her actor rows are gone; bot's stay
    assert "a&b=c%d" not in after["messages"].values["user_id"]  # its scope is gone: resolves to nothing


def test_file_values_bounds_never_read_as_an_absence(tmp_path, history):
    path, db = history
    fill(db)
    assert {s: v.status for s, v in values(path, max_rows=5).items()} == {
        "history": "scan_incomplete",
        "messages": "scan_incomplete",
    }
    assert values(path, max_rows=5)["history"].rows == 6
    assert {s: v.status for s, v in values(path, max_values=2).items()} == {
        "history": "ok",  # alice, bot
        "messages": "scan_incomplete",
    }
    assert {s: v.status for s, v in values(None).items()} == {
        "history": "unconfigured",
        "messages": "unconfigured",
    }
    missing = values(str(tmp_path / "gone.db"))
    assert {v.error_class for v in missing.values()} == {"SideStoreMissing"}
    # A LIMIT that cut the fetch short is scan_incomplete before any value is filtered out (an empty
    # actor_id here): never "ok" with values past the LIMIT unread.
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE history SET actor_id = '' WHERE memory_id = ?", [FOREIGN])
    assert values(path, max_values=2)["history"].status == "scan_incomplete"  # '', alice, bot
    assert values(path, max_values=3)["history"].values == {"user_id": frozenset({"alice", "bot"})}
    old = str(tmp_path / "old.db")
    with sqlite3.connect(old) as conn:
        conn.execute("CREATE TABLE history (id TEXT, memory_id TEXT)")  # no actor_id, no messages
    got = values(old)
    assert got["history"].error_class == "SideSchemaUnknown" and got["messages"].status == "absent"
    with pytest.raises(ValueError):
        p.file_values(path, "entities")


def test_the_connectors_list_values_and_probe_per_side(history):
    from test_sdk_mem0 import HASHER

    import memvoy_connectors

    path, db = history
    fill(db)
    pg = memvoy_connectors.load("mem0_pgvector")(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": path},
        {"conninfo": "x"},
        HASHER,
    )
    got = pg.subject_values(["messages", "history"])
    assert list(got) == ["history", "messages"] and got["history"].values["user_id"] == {"alice", "bot"}
    assert pg.subject_values(["entities"])["entities"].status == "error"  # db.invalid: the class only
    assert list(pg.probe([MINE], ALICE, ["messages"])) == ["messages"]
    with pytest.raises(ValueError, match="sides"):
        pg.probe([MINE], ALICE, ["side"])
    with pytest.raises(ValueError, match="sides"):
        pg.subject_values(["side"])
    hosted = memvoy_connectors.load("mem0_platform")({"project_id": "p"}, {"api_key": "x"}, HASHER)
    assert {v.status for v in hosted.subject_values().values()} == {"not_checkable"}
    assert list(hosted.probe([MINE], ALICE, ["history"])) == ["history"]


# ---- the customer's erasure script on a real history file (plan and prove S3) --------------------------


class HistoryOnly:
    """The customer's `Memory` as the script's purges see it: its history file (a real Mem0 2.2.1
    SQLiteManager); every memory already deleted from the collection."""

    def __init__(self, db: SQLiteManager) -> None:
        self.db = db

    def get(self, memory_id: str) -> None:
        return None


def test_the_erasure_script_removes_what_the_probe_counts(history, capsys):
    path, db = history
    fill(db)
    subject = [{"user_id": "alice", "agent_id": "bot"}, {"user_id": "a&b=c%d"}]
    items = [
        {"n": 1, "op": "purge_side", "native_id": MINE.upper(), "side": "history"},
        {"n": 2, "op": "purge_side", "native_id": OTHER, "side": "history"},
        {"n": 3, "op": "purge_side", "side": "messages"},
    ]
    namespace: dict[str, Any] = {"__name__": "memvoy_plan"}
    source = export.script("python", "01JF3Q8M2N4P6R8T0V2X4Z6B8F", items, subjects=subject)
    exec(compile(source, "plan.py", "exec"), namespace)  # noqa: S102 - the generated script
    store = namespace["OssStore"](HistoryOnly(db))

    assert namespace["main"]([], store=store) == 0  # a dry run counts what probe counts
    out = capsys.readouterr().out
    assert "item 1 purge_side history: would purge 4 history row(s), one transaction for 2 item(s)" in out
    assert "item 3 purge_side messages: would purge 2 messages row(s)" in out
    assert len(rows(path, "history")) == 6

    assert namespace["main"](["--apply"], store=store) == 0
    out = capsys.readouterr().out
    assert "item 2 purge_side history: purged 4 history row(s)" in out and CANARY not in out
    after = probe(path, [MINE, OTHER], subject)
    assert {s: r.status for s, r in after.items()} == {"history": "clean", "messages": "clean"}
    assert sorted(rows(path, "history")) == sorted([(FOREIGN,), (BOTS,)])  # nobody else's rows
    assert len(rows(path, "messages")) == 5
    assert namespace["main"](["--apply"], store=store) == 0  # a re-run is harmless
    assert capsys.readouterr().out.count("already applied (nothing left)") == 3
