"""The mem0_pgvector main-store writer (executor groundwork W1), without a database.

Mem0 2.2.1's own update is the reference: its payload and history row are compared field by field.
The Postgres paths (the locked write, entities, erase) run in test_connectors_mem0_pgvector.py.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest

from memvoy_connectors.contract import Record
from memvoy_connectors.testkit import CANARY
from memvoy_writers import mem0_pgvector as w

mem0_main = pytest.importorskip("mem0.memory.main")
from mem0.memory.storage import SQLiteManager  # type: ignore[import-untyped]  # noqa: E402
from test_sdk_mem0 import HASHER  # noqa: E402

MID = str(uuid.uuid4())
OLD, NOW_TEXT = f"{CANARY} likes tea", f"{CANARY} likes coffee"


def existing() -> dict[str, Any]:
    return {
        "data": NOW_TEXT,
        "hash": "x",
        "text_lemmatized": NOW_TEXT,
        "created_at": "2026-12-01T10:00:00+00:00",
        "updated_at": "2026-12-02T10:00:00+00:00",
        "user_id": "alice",
        "agent_id": "bot",
        "actor_id": "alice",
        "role": "user",
        "category": "food",
    }


def mem0_update(payload: dict[str, Any], text: str) -> tuple[dict[str, Any], tuple[Any, ...], dict[str, Any]]:
    """Run Mem0 2.2.1's `Memory._update_memory` against fakes; return (payload, history args, kwargs)."""
    written: dict[str, Any] = {}
    history: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    fake = SimpleNamespace(
        vector_store=SimpleNamespace(
            get=lambda vector_id: SimpleNamespace(payload=dict(payload)),
            update=lambda vector_id, vector, payload: written.update(payload),
        ),
        db=SimpleNamespace(add_history=lambda *a, **k: history.append((a, k))),
        embedding_model=SimpleNamespace(embed=lambda t, a=None: [0.0]),
        _remove_memory_from_entity_store=lambda *a: None,
        _link_entities_for_memory=lambda *a: None,
    )
    mem0_main.Memory._update_memory(fake, MID, text, {text: [0.0]})
    return written, history[0][0], history[0][1]


def test_the_payload_is_mem0s():
    theirs, _, _ = mem0_update(existing(), OLD)
    ours = w.mem0_payload(existing(), OLD, datetime.now(timezone.utc))
    assert set(ours) == set(theirs)
    assert {k: v for k, v in ours.items() if k != "updated_at"} == {
        k: v for k, v in theirs.items() if k != "updated_at"
    }
    assert datetime.fromisoformat(ours["updated_at"]).tzinfo is not None
    assert w.mem0_payload({}, OLD)["created_at"] is None  # Mem0 writes the key even when it had none


def test_the_history_row_is_mem0s(tmp_path):
    path = str(tmp_path / "history.db")
    db = SQLiteManager(path)
    try:
        theirs, args, kwargs = mem0_update(existing(), OLD)
        db.add_history(*args, **kwargs)
        w.Mem0PgvectorWriter._add_history(path, MID, NOW_TEXT, OLD, theirs)
        conn = sqlite3.connect(path)
        rows = conn.execute(
            "SELECT memory_id, old_memory, new_memory, event, created_at, updated_at, is_deleted, actor_id, "
            "role "
            "FROM history ORDER BY rowid"
        ).fetchall()
        conn.close()
        assert len(rows) == 2 and rows[0] == rows[1]
        assert rows[0][1:4] == (NOW_TEXT, OLD, "UPDATE")
    finally:
        db.close()


def test_entity_text_is_normalized_as_mem0_does():
    for text in ("  Ada   LOVELACE ", "paris", "\tNew\nYork "):
        assert w.normalize_entity(text) == mem0_main.Memory._normalize_entity_text(text)


class Stubbed(w.Mem0PgvectorWriter):
    """No database: `current` comes from a dict, and a write fails the test."""

    def __init__(self, history: str | None, held: str | None) -> None:
        super().__init__(
            {"host": "db.invalid", "collection_name": "memories", "history_db_path": history},
            {"conninfo": "host=db.invalid"},
            HASHER,
            embedder=SimpleNamespace(embed=lambda t, a=None: [0.0]),
        )
        self.held = held

    def current(self, native_id: str) -> Record | None:
        return None if self.held is None else Record(native_id, self.held)

    def _write(self, *args: Any) -> Any:
        raise AssertionError("no write expected")


@pytest.fixture
def history(tmp_path) -> str:
    path = str(tmp_path / "history.db")
    db = SQLiteManager(path)
    db.add_history(MID, None, OLD, "ADD")
    db.add_history(MID, OLD, NOW_TEXT, "UPDATE")
    db.add_history(MID, NOW_TEXT, None, "DELETE", is_deleted=1)
    db.close()
    return path


def refs(path: str) -> dict[str, str]:
    conn = sqlite3.connect(path)
    out = {event: ref for ref, event in conn.execute("SELECT id, event FROM history")}
    conn.close()
    return out


def test_the_precondition_decides_before_any_write(history):
    ref = refs(history)["ADD"]
    old, now = HASHER.content(OLD), HASHER.content(NOW_TEXT)
    assert Stubbed(history, OLD).restore(MID, ref, now).status == "already"  # a resumed step
    assert Stubbed(history, f"{CANARY} newer").restore(MID, ref, now).status == "changed_since_plan"
    assert Stubbed(history, None).restore(MID, ref, now).status == "absent"
    assert (
        Stubbed(history, NOW_TEXT).restore(MID, ref, now, expected_after_hash=now).status
        == "version_mismatch"
    )
    assert Stubbed(history, NOW_TEXT).restore(MID, refs(history)["DELETE"], now).status == "version_missing"
    assert Stubbed(history, NOW_TEXT).restore(MID, str(uuid.uuid4()), now).status == "version_missing"
    other = str(uuid.uuid4())
    assert Stubbed(history, NOW_TEXT).restore(other, ref, now).status == "version_missing"  # not its row
    result = Stubbed(history, OLD).restore(MID.upper(), ref, now, expected_after_hash=old)
    assert result.status == "already" and CANARY not in repr(result)


def test_restore_inputs_and_configuration_raise(history, tmp_path):
    ref, now = refs(history)["ADD"], HASHER.content(NOW_TEXT)
    with pytest.raises(ValueError, match="UUIDs"):
        Stubbed(history, NOW_TEXT).restore("history:1", ref, now)
    with pytest.raises(ValueError, match="ref"):
        Stubbed(history, NOW_TEXT).restore(MID, "", now)
    with pytest.raises(ValueError, match="expected_current_hash"):
        Stubbed(history, NOW_TEXT).restore(MID, ref, "")
    with pytest.raises(ValueError, match="history_db_path"):
        Stubbed(None, NOW_TEXT).restore(MID, ref, now)
    missing = Stubbed(str(tmp_path / "gone.db"), NOW_TEXT)
    with pytest.raises(w.side_mod.SideStoreMissing):  # a missing mount is never "no such version"
        missing.restore(MID, ref, now)
    no_conn = Stubbed(history, NOW_TEXT)
    no_conn._credentials = {}
    with pytest.raises(ValueError, match="conninfo"):
        no_conn.restore(MID, ref, now)


def test_a_failed_write_is_an_error_class_not_a_message(history):
    class Failing(Stubbed):
        def _write(self, *args: Any) -> Any:
            raise RuntimeError(f"{CANARY} in a driver message")

    result = Failing(history, NOW_TEXT).restore(MID, refs(history)["ADD"], HASHER.content(NOW_TEXT))
    assert result == w.WriteResult("error", error_class="RuntimeError")


def test_restore_writes_and_adds_mem0s_history_row(history):
    class Writing(Stubbed):
        def _write(self, memory_id: str, text: str, *args: Any) -> Any:
            assert memory_id == MID and text == OLD
            return memory_id, NOW_TEXT, w.mem0_payload(existing(), text)

    result = Writing(history, NOW_TEXT).restore(MID, refs(history)["ADD"], HASHER.content(NOW_TEXT))
    assert result == w.WriteResult("restored", 1, history="written")
    conn = sqlite3.connect(history)
    last = conn.execute(
        "SELECT old_memory, new_memory, event, actor_id FROM history ORDER BY rowid DESC"
    ).fetchone()
    conn.close()
    assert last == (NOW_TEXT, OLD, "UPDATE", "alice")


def test_erase_and_probe_need_uuids_and_a_conninfo():
    writer = Stubbed(None, None)
    with pytest.raises(ValueError, match="UUIDs"):
        writer.erase(["entity:x"], purge_history=True)
    writer._credentials = {}
    with pytest.raises(ValueError, match="conninfo"):
        writer.probe([MID])


# ---- a deleted memory restored under a new id (W1b) ------------------------------------------------

NEW = str(uuid.uuid4())
OWNER = {"user_id": "alice", "agent_id": "bot"}


def signed(owner: dict[str, str]) -> dict[str, dict[str, str]]:
    """Owner keys as a signed step carries them: native {v, h} pairs."""
    return {k: {"v": v, "h": HASHER.native(v)} for k, v in owner.items()}


SCOPE = signed(OWNER)


def mem0_create(
    text: str, metadata: dict[str, Any]
) -> tuple[dict[str, Any], tuple[Any, ...], dict[str, Any]]:
    """Run Mem0 2.2.1's `Memory._create_memory` against fakes; return (payload, history args, kwargs)."""
    written: dict[str, Any] = {}
    history: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    fake = SimpleNamespace(
        vector_store=SimpleNamespace(insert=lambda vectors, ids, payloads: written.update(payloads[0])),
        db=SimpleNamespace(add_history=lambda *a, **k: history.append((a, k))),
        embedding_model=SimpleNamespace(embed=lambda t, memory_action=None: [0.0]),
    )
    mem0_main.Memory._create_memory(fake, text, {text: [0.0]}, metadata)
    return written, history[0][0], history[0][1]


def test_a_new_memory_payload_and_history_row_are_mem0s(tmp_path):
    theirs, args, kwargs = mem0_create(OLD, {**OWNER, "actor_id": "alice", "role": "user"})
    ours = w.new_payload(OWNER, OLD, "alice", "user")
    skip = {"created_at", "updated_at"}
    assert {k: v for k, v in ours.items() if k not in skip} == {
        k: v for k, v in theirs.items() if k not in skip
    }
    assert set(ours) == set(theirs) and ours["created_at"] == ours["updated_at"]
    path = str(tmp_path / "history.db")
    db = SQLiteManager(path)
    try:
        db.add_history(*args, **kwargs)
        w.Mem0PgvectorWriter._add_history(path, args[0], None, OLD, theirs)
        conn = sqlite3.connect(path)
        rows = conn.execute(
            "SELECT memory_id, old_memory, new_memory, event, created_at, updated_at, is_deleted, actor_id, "
            "role FROM history ORDER BY rowid"
        ).fetchall()
        conn.close()
        assert rows[0] == rows[1] and rows[0][1:4] == (None, OLD, "ADD")
    finally:
        db.close()


class Undeleting(Stubbed):
    """`current` per id; `_insert` records the step instead of writing."""

    def __init__(self, history: str | None, held: dict[str, str], embedder: Any = None) -> None:
        super().__init__(history, None)
        self.by_id = held
        self.inserted: list[w.RestoreStep] = []
        if embedder is not None:
            self._embedder = embedder

    def current(self, native_id: str) -> Record | None:
        text = self.by_id.get(native_id)
        return None if text is None else Record(native_id, text)

    def _insert(self, step: w.RestoreStep, version: Any, vector: Any, entities: Any) -> Any:
        self.inserted.append(step)
        return (
            step.restore_as,
            None,
            w.new_payload(w._owner(step.scope or {}), version.text, version.actor_id, version.role),
        )


def test_a_deleted_memory_comes_back_only_under_a_new_id_with_its_scope(history):
    ref = refs(history)["ADD"]
    old = HASHER.content(OLD)

    def undelete(writer: Undeleting, **kw: Any) -> w.WriteResult:
        return writer.restore(MID, ref, "absent", old, scope=SCOPE, restore_as=NEW.upper(), **kw)

    assert Stubbed(history, None).restore(MID, ref, "absent").status == "absent"  # no new id: refused
    assert undelete(Undeleting(history, {NEW: OLD})).status == "already"  # a resumed step
    assert undelete(Undeleting(history, {NEW: NOW_TEXT})).status == "changed_since_plan"
    assert undelete(Undeleting(history, {MID: NOW_TEXT})).status == "changed_since_plan"  # it came back
    writer = Undeleting(history, {})
    result = undelete(writer)
    assert result == w.WriteResult("restored", 1, history="written") and CANARY not in repr(result)
    (step,) = writer.inserted
    assert (step.native_id, step.restore_as, step.scope) == (MID, NEW, SCOPE)
    conn = sqlite3.connect(history)
    last = conn.execute(
        "SELECT memory_id, old_memory, new_memory, event FROM history ORDER BY rowid DESC"
    ).fetchone()
    conn.close()
    assert last == (NEW, None, OLD, "ADD")


@pytest.mark.parametrize(
    ("kw", "match"),
    [
        ({"scope": SCOPE}, "both"),
        ({"restore_as": NEW}, "both"),
        ({"scope": SCOPE, "restore_as": MID.upper()}, "new id"),
        ({"scope": SCOPE, "restore_as": "mem:1"}, "UUIDs"),
        ({"scope": {}, "restore_as": NEW}, "scope"),
        ({"scope": signed({"user_id": "alice", "app_id": "x"}), "restore_as": NEW}, "scope"),
        ({"scope": {"user_id": "alice"}, "restore_as": NEW}, "pairs"),  # plain strings: not as signed
        ({"scope": {"user_id": {"v": "", "h": HASHER.native("")}}, "restore_as": NEW}, "pairs"),
        ({"scope": {"user_id": {"v": "alice", "h": HASHER.native("bob")}}, "restore_as": NEW}, "keyed hash"),
        ({"scope": SCOPE, "restore_as": NEW, "expected_current_hash": HASHER.content(NOW_TEXT)}, "absent"),
    ],
)
def test_restoring_a_deleted_memory_checks_its_inputs(history, kw, match):
    kw = {"expected_current_hash": "absent", **kw}
    with pytest.raises(ValueError, match=match):
        Undeleting(history, {}).restore(MID, refs(history)["ADD"], kw.pop("expected_current_hash"), **kw)


class Batching:
    def __init__(self) -> None:
        self.batches: list[tuple[str, int]] = []

    def embed(self, text: str, memory_action: str | None = None) -> list[float]:
        raise AssertionError("restore_many embeds in batches")

    def embed_batch(self, texts: list[str], memory_action: str = "add") -> list[list[float]]:
        self.batches.append((memory_action, len(texts)))
        return [[float(len(t))] for t in texts]


def test_restore_many_embeds_per_chunk_and_checks_every_step_first(tmp_path, monkeypatch):
    path = str(tmp_path / "history.db")
    db = SQLiteManager(path)
    ids = [str(uuid.uuid4()) for _ in range(5)]
    for i, memory_id in enumerate(ids):
        db.add_history(memory_id, None, f"{CANARY} memory {i}", "ADD")
        db.add_history(memory_id, f"{CANARY} memory {i}", None, "DELETE", is_deleted=1)
    db.close()
    import mem0.utils.entity_extraction

    monkeypatch.setattr(
        mem0.utils.entity_extraction,
        "extract_entities_batch",
        lambda texts, batch_size=32: [[("PERSON", "Ada"), ("PERSON", " ada ")] for _ in texts],
    )
    news = [str(uuid.uuid4()) for _ in ids]
    steps = [
        w.RestoreStep(m, refs_of(path, m), "absent", scope=signed({"user_id": "alice"}), restore_as=n)
        for m, n in zip(ids, news, strict=True)
    ]
    embedder = Batching()
    writer = Undeleting(path, {}, embedder)
    with pytest.raises(ValueError, match="scope"):
        list(
            writer.restore_many([*steps, w.RestoreStep(ids[0], "r", "absent", scope={}, restore_as=news[0])])
        )
    assert writer.inserted == [] and embedder.batches == []  # nothing written before the bad step
    results = list(writer.restore_many(steps, chunk=2))
    assert [r.status for r in results] == ["restored"] * 5
    assert [s.restore_as for s in writer.inserted] == news
    assert embedder.batches == [("add", 2), ("add", 1)] * 2 + [("add", 1), ("add", 1)]  # texts, entities


def refs_of(path: str, memory_id: str) -> str:
    conn = sqlite3.connect(path)
    (ref,) = conn.execute(
        "SELECT id FROM history WHERE memory_id = ? AND event = 'ADD'", (memory_id,)
    ).fetchone()
    conn.close()
    return str(ref)
