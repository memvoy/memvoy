"""Mem0 side copies (Mem0 gaps G2, memvoy#108): helpers, derived_from, and the history file's passes.

No database needed: the history file is a real Mem0 2.2.1 SQLite file, and the two Postgres queries the
history and messages passes make (the entity table lookup, the collection's scopes) are stubbed. The
entity table itself is tested against Postgres in test_connectors_mem0_pgvector.py.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterator
from typing import Any

import orjson
import pytest
from test_connectors_contract import check
from test_sdk_mem0 import HASHER

import memvoy_connectors
from memvoy import _storeref
from memvoy_connectors import PAUSE, Builder, Observation, Record
from memvoy_connectors import mem0_pgvector as pgc
from memvoy_connectors import mem0_side as side
from memvoy_connectors.emitter import MAX_DERIVED_FROM
from memvoy_connectors.testkit import CANARY

mem0_main = pytest.importorskip("mem0.memory.main")
from mem0.memory.storage import SQLiteManager  # type: ignore[import-untyped]  # noqa: E402

MAIN_REF = f"pgvector:{HASHER.host_exact('db:5432/app')}:{HASHER.native('memories')}"


def side_builder(kind: str = "mem0_entities") -> Builder:
    return Builder(HASHER, kind, _storeref.side_ref(kind, MAIN_REF), side_of=MAIN_REF)


# ---- pinned Mem0 2.2.1 shapes -----------------------------------------------------------------------


def test_entity_table_name_and_session_scope_follow_mem0():
    assert mem0_main._entity_collection_name("pgvector", "memories") == "memories" + side.ENTITY_SUFFIX
    for filters in (
        {"user_id": "alice"},
        {"user_id": "a&b=c%d", "agent_id": "bot", "run_id": "r1"},
        {"agent_id": "only-agent"},
    ):
        assert side.parse_session_scope(mem0_main._build_session_scope(filters)) == filters
    for bad in ("", "user_id", "user_id=", "other=x", "user_id=a&user_id=b", None, 7):
        assert side.parse_session_scope(bad) is None


def test_prefixes_tell_side_ids_from_collection_ids():
    nid = str(uuid.uuid4())
    assert side.side_of(nid) is None
    for name in side.SIDES:
        value = side.PREFIX[name] + nid
        assert side.side_of(value) == name and side.strip(name, value) == nid
    assert side.strip(side.ENTITIES, side.PREFIX[side.ENTITIES]) is None
    assert side.strip(side.HISTORY, side.PREFIX[side.ENTITIES] + nid) is None


def test_side_ref_swaps_the_provider_for_the_side_kind():
    for kind in side.SIDE_KIND.values():
        ref = _storeref.side_ref(kind, MAIN_REF)
        assert ref == kind + MAIN_REF[len("pgvector") :] and _storeref.REF_SHAPE.fullmatch(ref)
    for kind, ref in (("mem0", MAIN_REF), ("mem0_entities", "pgvector:x:y"), ("mem0_history", 3)):
        with pytest.raises(ValueError, match="side kind"):
            _storeref.side_ref(kind, ref)  # type: ignore[arg-type]


# ---- Builder.version_observed(derived_from=) -----------------------------------------------------


def test_derived_from_is_deduplicated_capped_and_only_for_side_copies():
    ids = [str(uuid.UUID(int=i)) for i in range(MAX_DERIVED_FROM + 5)]
    record = Record("entity:" + ids[0], CANARY)
    b = side_builder()
    obs = b.version_observed(
        record,
        observation="reconcile",
        precision="coarse",
        history="none",
        derived_from=["", ids[1], ids[1], ids[2]],
    )
    check(obs.event, "version.observed")
    assert obs.event["derived_from"] == [{"v": i, "h": HASHER.native(i)} for i in ids[1:3]]
    assert "derived_from_truncated" not in obs.event and obs.event["store"]["side_of"] == MAIN_REF  # type: ignore[index]

    full = b.version_observed(
        record, observation="reconcile", precision="coarse", history="none", derived_from=ids
    )
    check(full.event, "version.observed")
    assert len(full.event["derived_from"]) == MAX_DERIVED_FROM  # type: ignore[arg-type]
    assert full.event["derived_from_truncated"] is True
    exact = b.version_observed(
        record,
        observation="reconcile",
        precision="coarse",
        history="none",
        derived_from=ids[:MAX_DERIVED_FROM],
    )
    assert "derived_from_truncated" not in exact.event

    empty = b.version_observed(
        record, observation="reconcile", precision="coarse", history="none", derived_from=[]
    )
    assert "derived_from" not in empty.event
    main = Builder(HASHER, "mem0", MAIN_REF)
    with pytest.raises(ValueError, match="side copy"):
        main.version_observed(
            record, observation="poll", precision="coarse", history="none", derived_from=ids[:1]
        )


# ---- history file passes (history, messages) -------------------------------------------------------


class Stub:
    """The connector's two Postgres queries for these passes: entity table lookup (no table) and the
    collection's scopes."""

    def __init__(self, scopes: list[tuple[object, ...]]) -> None:
        self.scopes = scopes
        self.calls: list[str] = []

    def __call__(self, query: str, params: Any = (), table: Any = None) -> list[Any]:
        self.calls.append(query)
        if "to_regclass" in query:
            return [(False, False, [])]
        if "DISTINCT" in query:
            return self.scopes
        raise AssertionError("unexpected query")


@pytest.fixture
def history(tmp_path) -> Iterator[tuple[str, SQLiteManager]]:
    path = str(tmp_path / "history.db")
    db = SQLiteManager(path)
    try:
        yield path, db
    finally:
        db.close()


def connector(path: str, stub: Stub, monkeypatch: pytest.MonkeyPatch) -> pgc.Mem0PgvectorConnector:
    c = memvoy_connectors.load("mem0_pgvector")(
        {"host": "db.invalid", "collection_name": "memories", "history_db_path": path}, {}, HASHER
    )
    assert isinstance(c, pgc.Mem0PgvectorConnector)
    monkeypatch.setattr(c, "_query", stub)
    return c


def sides(c: pgc.Mem0PgvectorConnector, known: dict[str, str], main_ids: list[str]) -> list[Observation]:
    by_kind: dict[str, dict[str, str]] = {s: {} for s in side.SIDES}
    for h, v in known.items():
        name = side.side_of(v)
        assert name is not None
        by_kind[name][h] = v
    out: list[Observation] = []
    for o in c._reconcile_sides(by_kind, {HASHER.native(m) for m in main_ids}):
        if o is PAUSE:
            continue
        assert isinstance(o, Observation)
        check(o.event, o.kind)
        assert CANARY not in orjson.dumps(o.event).decode()
        out.append(o)
    return out


def of(observations: list[Observation], kind: str, store: str) -> list[Observation]:
    return [o for o in observations if o.kind == kind and o.event["store"]["kind"] == store]  # type: ignore[index]


def test_history_and_messages_of_this_collection_are_sent_then_known(history, monkeypatch):
    path, db = history
    mine, foreign = str(uuid.uuid4()), str(uuid.uuid4())
    db.add_history(mine, None, f"{CANARY} added", "ADD", created_at="2026-12-17T01:00:00+00:00")
    db.add_history(
        mine, f"{CANARY} added", f"{CANARY} updated", "UPDATE", updated_at="2026-12-17T02:00:00+00:00"
    )
    db.add_history(mine, f"{CANARY} updated", None, "DELETE", is_deleted=1)
    db.add_history(foreign, None, f"{CANARY} another collection", "ADD")  # a shared history file
    db.save_messages([{"role": "user", "content": f"{CANARY} hi"}], "user_id=alice")
    db.save_messages([{"role": "user", "content": f"{CANARY} other"}], "user_id=zed")  # not a scope here
    stub = Stub([("alice", None, None)])
    c = connector(path, stub, monkeypatch)
    got = sides(c, {}, [mine])

    hist = of(got, "version.observed", "mem0_history")
    assert len(hist) == 3
    assert all(o.event["derived_from"] == [{"v": mine, "h": HASHER.native(mine)}] for o in hist)
    assert {o.event["content_hash"] for o in hist} == {
        HASHER.content(f"{CANARY} added"),
        HASHER.content(f"{CANARY} updated"),  # the update, and the delete's old_memory
    }
    assert all(str(o.native_value).startswith("history:") for o in hist)
    ref = hist[0].event["store"]
    assert ref == {
        "kind": "mem0_history",
        "ref": _storeref.side_ref("mem0_history", c.builder.store["ref"]),
        "side_of": c.builder.store["ref"],
    }
    (msg,) = of(got, "version.observed", "mem0_messages")
    assert msg.event["content_hash"] == HASHER.content(f"{CANARY} hi") and "derived_from" not in msg.event
    assert msg.event["scope"] == {"user_id": {"v": "alice", "h": HASHER.native("alice")}}
    done = {o.event["store"]["kind"]: o.event for o in got if o.kind == "reconcile.done"}  # type: ignore[index]
    assert set(done) == {"mem0_history", "mem0_messages"}  # no entity table, none known: silent
    assert (done["mem0_history"]["seen"], done["mem0_history"]["status"]) == (4, "ok")
    assert (done["mem0_messages"]["seen"], done["mem0_messages"]["absent"]) == (2, 0)

    assert len([q for q in stub.calls if "DISTINCT" in q]) == 1  # the scopes are read once a pass

    assert msg.id_hash is None and msg.native_value is None  # the host keeps no message ids
    known = {str(o.id_hash): str(o.native_value) for o in got if o.kind == "version.observed" and o.id_hash}
    again = sides(c, known, [])  # the memory is gone from the collection now: its history stays known
    assert not [o for o in again if o.kind in ("version.observed", "record.absent")]  # messages: sent before

    # Mem0 keeps the last 10 messages per scope: an 11th evicts the first. Churn, not a delete: no absence.
    db.save_messages([{"role": "user", "content": f"{CANARY} {i}"} for i in range(10)], "user_id=alice")
    churn = sides(c, known, [])
    assert len(of(churn, "version.observed", "mem0_messages")) == 10
    assert not of(churn, "record.absent", "mem0_messages")
    assert (
        next(
            o for o in churn if o.kind == "reconcile.done" and o.event["store"]["kind"] == "mem0_messages"
        ).event[  # type: ignore[index]
            "absent"
        ]
        == 0
    )

    with sqlite3.connect(path) as conn:
        conn.execute("DELETE FROM history WHERE event = 'DELETE'")
    gone = sides(c, known, [])
    (absent,) = [o for o in gone if o.kind == "record.absent"]
    assert absent.event["store"]["kind"] == "mem0_history"  # type: ignore[index]
    assert absent.native_value in {o.native_value for o in hist}


def test_unknown_schema_and_a_lost_side_copy_are_reported_not_silent(tmp_path, monkeypatch):
    path = str(tmp_path / "history.db")
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE history (id TEXT PRIMARY KEY, memory_id TEXT)")  # not Mem0 2.2.1
    entity = side.PREFIX[side.ENTITIES] + str(uuid.uuid4())
    message = side.PREFIX[side.MESSAGES] + str(uuid.uuid4())
    known = {HASHER.native(entity): entity, HASHER.native(message): message}
    got = sides(connector(path, Stub([]), monkeypatch), known, [])
    done = {o.event["store"]["kind"]: o.event for o in got if o.kind == "reconcile.done"}  # type: ignore[index]
    assert done["mem0_history"]["error_class"] == "SideSchemaUnknown"
    assert done["mem0_entities"]["error_class"] == "SideStoreMissing"  # known entities, table gone
    assert done["mem0_messages"]["error_class"] == "SideStoreMissing"  # known messages, table gone
    assert all(d["status"] == "error" and d["absent"] == 0 for d in done.values())
    assert not [o for o in got if o.kind == "record.absent"]

    missing = str(tmp_path / "nowhere.db")
    got = sides(connector(missing, Stub([]), monkeypatch), {HASHER.native(message): message}, [])
    assert [o.event["error_class"] for o in got] == ["SideStoreMissing"]


def test_known_side_ids_never_reach_the_collection_absence_check(monkeypatch):
    """reconcile() splits `known`: prefixed ids go to their side pass, so a side id is never reported
    absent from the collection."""
    c = memvoy_connectors.load("mem0_pgvector")({"host": "db.invalid"}, {}, HASHER)
    entity = side.PREFIX[side.ENTITIES] + str(uuid.uuid4())
    main = str(uuid.uuid4())
    got: dict[str, object] = {}

    def fake_sides(side_known: Any, seen: Any) -> Iterator[Observation]:
        got["side_known"] = side_known
        return iter(())

    def fake_query(query: str, params: Any = (), table: Any = None) -> list[Any]:
        return [(uuid.UUID(main), True, True, True, None)] if "LIMIT" in query else []

    monkeypatch.setattr(c, "_query", fake_query)
    monkeypatch.setattr(c, "_reconcile_sides", fake_sides)
    out = [
        o for o in c.reconcile({HASHER.native(entity): entity, HASHER.native(main): main}) if o is not PAUSE
    ]
    assert not [o for o in out if o.kind == "record.absent"]  # type: ignore[union-attr]
    assert got["side_known"][side.ENTITIES] == {HASHER.native(entity): entity}  # type: ignore[index]
