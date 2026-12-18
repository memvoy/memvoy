"""The rollback script a customer runs for Mem0 (S3, briefs/plan-export-contract.md).

The generated script is compiled and run here against fakes of Mem0's own APIs (`Memory` for OSS,
`MemoryClient` for hosted), through the script's own adapters. The Postgres test in
test_connectors_mem0_pgvector.py runs it against a real Mem0 2.2.1.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from memvoy_connectors.testkit import CANARY
from memvoy_export import mem0_pgvector, mem0_platform

PLAN = "01JF3Q8M2N4P6R8T0V2X4Z6B8F"


def md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()  # noqa: S324 - Mem0's own hash


class FakeMemory:
    """Mem0 2.2.1's `Memory` surface the OSS script uses."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[str, dict[str, str]]] = {}
        self.created: dict[str, str] = {}
        self.calls: list[str] = []

    def put(self, text: str, created_at: datetime | None = None, **scope: str) -> str:
        memory_id = str(uuid.uuid4())
        self.rows[memory_id] = (text, scope)
        self.created[memory_id] = (created_at or datetime.now(timezone.utc)).isoformat()
        return memory_id

    def get(self, memory_id: str) -> dict[str, Any] | None:
        row = self.rows.get(memory_id)
        return {"id": memory_id, "memory": row[0], "hash": md5(row[0])} if row else None

    def update(self, memory_id: str, text: str) -> None:
        self.calls.append("update")
        self.rows[memory_id] = (text, self.rows[memory_id][1])

    def delete(self, memory_id: str) -> None:
        self.calls.append("delete")
        del self.rows[memory_id]

    def get_all(self, *, filters: dict[str, str], top_k: int) -> dict[str, Any]:
        return {
            "results": [
                {"id": i, "memory": t, "created_at": self.created[i]}
                for i, (t, s) in self.rows.items()
                if all(s.get(k) == v for k, v in filters.items())
            ][:top_k]
        }

    def add(self, text: str, *, infer: bool, **scope: str) -> dict[str, Any]:
        assert infer is False  # the text as it was, never re-extracted
        self.calls.append("add")
        return {"results": [{"id": self.put(text, **scope), "event": "ADD"}]}


class MemoryNotFoundError(Exception):
    pass


class FakeClient(FakeMemory):
    """mem0ai's `MemoryClient` surface the hosted script uses."""

    def get(self, memory_id: str) -> dict[str, Any] | None:
        row = super().get(memory_id)
        if row is None:
            raise MemoryNotFoundError()
        return row

    def update(self, memory_id: str, text: str | None = None) -> None:  # type: ignore[override]
        assert text is not None
        super().update(memory_id, text)

    def get_all(self, *, filters: dict[str, str], page: int, page_size: int) -> list[dict[str, Any]]:  # type: ignore[override]
        rows = super().get_all(filters=filters, top_k=10**6)["results"]
        return rows[(page - 1) * page_size : page * page_size]

    def add(self, messages: list[dict[str, str]], *, infer: bool, **ids: str) -> dict[str, Any]:  # type: ignore[override]
        assert set(ids) <= {"user_id", "agent_id", "app_id", "run_id"}  # top level, as POST /v3/memories/add/
        (message,) = messages
        return super().add(message["content"], infer=infer, **ids)


def load(source: str) -> dict[str, Any]:
    namespace: dict[str, Any] = {"__name__": "memvoy_plan"}
    exec(compile(source, f"memvoy-plan-{PLAN}.py", "exec"), namespace)  # noqa: S102 - the generated script
    return namespace


def plan(fake: FakeMemory, scope: dict[str, str]) -> tuple[list[dict[str, object]], dict[str, str]]:
    """A rollback: one memory to update back, one deleted memory to recreate, one to delete, and one
    the agent changed after the plan."""
    old, now = f"{CANARY} likes tea", f"{CANARY} likes coffee"
    ids = {
        "update": fake.put(now, **scope),
        "delete": fake.put(f"{CANARY} wrong fact", **scope),
        "changed": fake.put(f"{CANARY} newer than the plan", **scope),
        "gone": str(uuid.uuid4()),
    }
    items: list[dict[str, object]] = [
        {"n": 1, "op": "update", "native_id": ids["update"], "text": old, "md5": md5(now)},
        {"n": 2, "op": "recreate", "native_id": ids["gone"], "text": f"{CANARY} was deleted", "scope": scope},
        {"n": 3, "op": "delete", "native_id": ids["delete"], "md5": md5(f"{CANARY} wrong fact")},
        {
            "n": 4,
            "op": "update",
            "native_id": ids["changed"],
            "text": old,
            "md5": md5(f"{CANARY} as planned"),
        },
    ]
    return items, ids


@pytest.mark.parametrize("store", ["mem0_pgvector", "mem0_platform"])
def test_the_script_applies_exactly_the_plan_and_skips_a_changed_item(store, capsys):
    hosted = store == "mem0_platform"
    fake = FakeClient() if hosted else FakeMemory()
    scope = {"user_id": "alice", "agent_id": "bot"}
    items, ids = plan(fake, scope)
    module = mem0_platform if hosted else mem0_pgvector
    script = load(module.script("python", PLAN, list(reversed(items))))  # plan order, whatever the input
    adapter = script["HostedStore" if hosted else "OssStore"](fake)
    before = dict(fake.rows)

    assert script["main"]([], store=adapter) == 1  # dry run: item 4 would be skipped
    out = capsys.readouterr().out
    assert fake.rows == before and fake.calls == []
    assert out.splitlines()[1:5] == [
        "item 1 update: would update",
        "item 2 recreate: would recreate",
        "item 3 delete: would delete",
        "item 4 update: skipped: the memory changed since the plan",
    ]

    assert script["main"](["--apply"], store=adapter) == 1
    out = capsys.readouterr().out
    assert fake.rows[ids["update"]] == (f"{CANARY} likes tea", scope)
    assert ids["delete"] not in fake.rows and ids["gone"] not in fake.rows
    (new_id,) = [i for i, (t, _) in fake.rows.items() if t == f"{CANARY} was deleted"]
    assert fake.rows[new_id][1] == scope and f"item 2 recreate: recreated as {new_id}" in out
    assert fake.rows[ids["changed"]][0] == f"{CANARY} newer than the plan"  # never overwritten
    assert sorted(fake.calls) == ["add", "delete", "update"]
    assert CANARY not in out  # the text is never printed

    assert script["main"](["--apply"], store=adapter) == 1  # a re-run is harmless
    out = capsys.readouterr().out
    assert "item 1 update: already applied" in out and "item 3 delete: already applied" in out
    assert f"item 2 recreate: already applied (as {new_id})" in out
    assert sorted(fake.calls) == ["add", "delete", "update"]  # nothing written twice


def test_applied_and_returned_items(capsys):
    fake = FakeMemory()
    back = fake.put("it came back", user_id="alice")
    gone = str(uuid.uuid4())
    items = [
        {"n": 1, "op": "update", "native_id": str(uuid.uuid4()), "state": "applied"},
        {"n": 2, "op": "recreate", "native_id": back, "text": "it came back", "scope": {"user_id": "alice"}},
        {"n": 3, "op": "update", "native_id": gone, "text": "x", "md5": md5("y")},
    ]
    script = load(mem0_pgvector.script("python", PLAN, items))
    assert script["main"](["--apply"], store=script["OssStore"](fake)) == 1
    assert capsys.readouterr().out.splitlines()[1:4] == [
        "item 1 update: already applied (checked at export)",
        "item 2 recreate: skipped: the old memory is back",
        "item 3 update: skipped: the memory is gone",
    ]
    assert fake.calls == []


def test_a_failing_item_is_reported_and_the_rest_still_run(capsys):
    fake = FakeMemory()
    first, second = fake.put("a", user_id="u"), fake.put("b", user_id="u")
    items = [
        {"n": 1, "op": "delete", "native_id": first, "md5": md5("a")},
        {"n": 2, "op": "delete", "native_id": second, "md5": md5("b")},
    ]
    script = load(mem0_pgvector.script("python", PLAN, items))
    adapter = script["OssStore"](fake)
    real = fake.delete
    fake.delete = lambda i: (_ for _ in ()).throw(RuntimeError("store down")) if i == first else real(i)  # type: ignore[method-assign]
    assert script["main"](["--apply"], store=adapter) == 1
    out = capsys.readouterr().out
    assert "item 1 delete: failed: RuntimeError (run with --debug for the message)" in out
    assert "item 2 delete: deleted" in out and "store down" not in out  # errors can quote the text
    fake.rows[second] = ("b", {"user_id": "u"})
    assert script["main"](["--apply", "--debug"], store=adapter) == 1
    assert "item 1 delete: failed: RuntimeError: store down" in capsys.readouterr().out


def test_an_identical_older_memory_is_not_taken_for_the_recreate(capsys):
    fake = FakeMemory()
    exported = datetime.now(timezone.utc)
    older = fake.put("same text", created_at=exported - timedelta(days=3), user_id="alice")
    item = {
        "n": 1,
        "op": "recreate",
        "native_id": str(uuid.uuid4()),
        "text": "same text",
        "scope": {"user_id": "alice"},
    }
    script = load(mem0_pgvector.script("python", PLAN, [item], exported_at=exported))
    assert script["main"](["--apply"], store=script["OssStore"](fake)) == 1
    out = capsys.readouterr().out
    assert f"item 1 recreate: skipped: an identical memory already exists in this scope ({older})" in out
    assert fake.calls == []  # the Admin decides
    with pytest.raises(ValueError, match="timezone"):
        mem0_pgvector.script("python", PLAN, [item], exported_at=datetime(2026, 12, 18))  # noqa: DTZ001


def test_the_script_runs_standalone_and_needs_a_config_for_oss(tmp_path):
    item = {"n": 1, "op": "delete", "native_id": str(uuid.uuid4()), "md5": md5("x")}
    path = tmp_path / f"memvoy-plan-{PLAN}.py"
    path.write_text(mem0_pgvector.script("python", PLAN, [item]))
    run = subprocess.run(
        [sys.executable, "-I", str(path), "--help"], capture_output=True, text=True, check=True
    )
    assert "--apply" in run.stdout and "--config" in run.stdout
    missing = subprocess.run([sys.executable, "-I", str(path)], capture_output=True, text=True)
    assert missing.returncode != 0 and "--config is required" in missing.stderr
    hosted = tmp_path / "hosted.py"
    hosted.write_text(mem0_platform.script("python", PLAN, [item]))
    run = subprocess.run(
        [sys.executable, "-I", str(hosted), "--help"], capture_output=True, text=True, check=True
    )
    assert "--config" not in run.stdout


@pytest.mark.parametrize(
    ("store", "item", "match"),
    [
        ("mem0_pgvector", {"op": "merge"}, "op must be"),
        ("mem0_pgvector", {"op": "update", "text": "x"}, "needs md5"),
        ("mem0_pgvector", {"op": "update", "md5": "0" * 32}, "needs text"),
        ("mem0_pgvector", {"op": "delete", "md5": "ABC"}, "needs md5"),
        ("mem0_pgvector", {"op": "recreate", "text": "x"}, "needs a scope"),
        ("mem0_pgvector", {"op": "recreate", "text": "x", "scope": {"app_id": "a"}}, "needs a scope"),
        ("mem0_platform", {"op": "recreate", "text": "x", "scope": {"user_id": ""}}, "needs a scope"),
        ("mem0_pgvector", {"op": "delete", "md5": "0" * 32, "state": "done"}, "state"),
    ],
)
def test_malformed_items_raise(store, item, match):
    module = mem0_platform if store == "mem0_platform" else mem0_pgvector
    with pytest.raises(ValueError, match=match):
        module.script("python", PLAN, [{"n": 1, "native_id": str(uuid.uuid4()), **item}])


def test_formats_plan_ids_and_numbering():
    item = {"n": 1, "op": "delete", "native_id": str(uuid.uuid4()), "md5": "0" * 32}
    for module in (mem0_pgvector, mem0_platform):
        with pytest.raises(ValueError, match="^format_not_supported$"):
            module.script("curl", PLAN, [item])
    with pytest.raises(ValueError, match="ULID"):
        mem0_pgvector.script("python", "../x", [item])
    with pytest.raises(ValueError, match="unique integer n"):
        mem0_pgvector.script("python", PLAN, [item, item])
    with pytest.raises(ValueError, match="at least one"):
        mem0_pgvector.script("python", PLAN, [])
    app = {
        "n": 2,
        "op": "recreate",
        "native_id": "m-1",
        "text": "x",
        "scope": {"app_id": "a", "user_id": "u"},
    }
    assert "'app_id': 'a'" in mem0_platform.script("python", PLAN, [app])  # hosted Mem0 has app_id
    tricky = {
        "n": 1,
        "op": "recreate",
        "native_id": "m",
        "text": "'''\"\"\"\\n\x00{x}",
        "scope": {"user_id": "u"},
    }
    assert load(mem0_pgvector.script("python", PLAN, [tricky]))["ITEMS"][0]["text"] == tricky["text"]


class PurgingMemory(FakeMemory):
    """FakeMemory with side copies: `purge` stands in for the script's own Postgres and SQLite purges
    (run for real in test_connectors_mem0_probe.py and test_connectors_mem0_pgvector.py)."""

    def __init__(self) -> None:
        super().__init__()
        self.side_rows = {"entities": 3, "history": 5, "messages": 2}
        self.purged: list[tuple[str, list[str], bool]] = []


def erasure(fake: PurgingMemory) -> tuple[list[dict[str, object]], dict[str, str]]:
    ids = {"delete": fake.put("about alice", user_id="alice"), "kept": fake.put("changed", user_id="alice")}
    gone = str(uuid.uuid4())
    items: list[dict[str, object]] = [
        {"n": 1, "op": "delete", "native_id": ids["delete"], "md5": md5("about alice")},
        {"n": 2, "op": "purge_side", "native_id": ids["delete"].upper(), "side": "entities"},
        {"n": 3, "op": "purge_side", "native_id": ids["delete"], "side": "history"},
        {"n": 4, "op": "purge_side", "native_id": gone, "side": "history"},
        {"n": 5, "op": "purge_side", "native_id": ids["kept"], "side": "history"},
        {"n": 6, "op": "purge_side", "side": "messages"},
    ]
    return items, {**ids, "gone": gone}


def purging_store(script: dict[str, Any], fake: PurgingMemory) -> Any:
    store = script["OssStore"](fake)

    def purge(side: str, ids: list[str], apply: bool) -> int:
        assert not (apply and [i for i in ids if i in fake.rows]), "a live memory's side copies were purged"
        fake.purged.append((side, ids, apply))
        rows = fake.side_rows[side]
        if apply:
            fake.side_rows[side] = 0
        return rows

    store.purge = purge
    return store


def test_side_copies_are_purged_after_the_deletes_one_transaction_per_side(capsys):
    fake = PurgingMemory()
    items, ids = erasure(fake)
    source = mem0_pgvector.script("python", PLAN, items, subjects=[{"user_id": "alice"}])
    script = load(source)
    assert script["SUBJECTS"] == [{"user_id": "alice"}]
    assert list(script["SIDE_SQL"]["history"]["memory"]) == sorted([ids["delete"], ids["gone"], ids["kept"]])
    store = purging_store(script, fake)

    assert script["main"]([], store=store) == 1  # item 5's memory is still there
    out = capsys.readouterr().out.splitlines()
    assert out[1:7] == [
        "item 1 delete: would delete",
        # a dry run counts the memory the script would delete as gone
        "item 2 purge_side entities: would purge 3 entities row(s), one transaction for 1 item(s)",
        "item 3 purge_side history: would purge 5 history row(s), one transaction for 2 item(s)",
        "item 4 purge_side history: would purge 5 history row(s), one transaction for 2 item(s)",
        "item 5 purge_side history: skipped: the memory is still there, so its own rows are kept; "
        "subject rows are purged",
        "item 6 purge_side messages: would purge 2 messages row(s), one transaction for 1 item(s)",
    ]
    assert fake.calls == [] and all(not apply for *_, apply in fake.purged)

    fake.purged.clear()
    assert script["main"](["--apply"], store=store) == 1
    out = "\n".join(capsys.readouterr().out.splitlines()[1:])
    assert out.index("item 1 delete: deleted") < out.index(
        "item 2 purge_side"
    )  # Mem0's delete writes history
    assert fake.purged == [
        ("entities", [ids["delete"]], True),
        ("history", [ids["delete"], ids["gone"]], True),
        ("messages", [], True),
    ]
    assert script["main"](["--apply"], store=store) == 1  # a re-run: nothing left, item 5 still skipped
    assert capsys.readouterr().out.count("already applied (nothing left)") == 4


def test_a_failing_purge_fails_its_side_copy_only(capsys):
    fake = PurgingMemory()
    items, _ = erasure(fake)
    script = load(mem0_pgvector.script("python", PLAN, items, subjects=[{"user_id": "alice"}]))
    store = purging_store(script, fake)
    real = store.purge
    store.purge = lambda side, ids, apply: (
        (_ for _ in ()).throw(RuntimeError(f"{CANARY} in the error"))
        if side == "history"
        else real(side, ids, apply)
    )
    assert script["main"](["--apply"], store=store) == 1
    out = capsys.readouterr().out
    assert "item 3 purge_side history: failed: RuntimeError (run with --debug for the message)" in out
    assert "item 6 purge_side messages: purged 2 messages row(s)" in out and CANARY not in out


@pytest.mark.parametrize(
    ("item", "subjects", "match"),
    [
        ({"side": "vectors", "native_id": str(uuid.uuid4())}, None, "needs a side"),
        ({"side": "history"}, None, "needs native_id"),
        ({"side": "entities", "native_id": "entity:" + str(uuid.uuid4())}, None, "needs native_id"),
        ({"side": "messages"}, None, "needs subjects"),
        ({"side": "messages"}, [{"actor_id": "alice"}], "scopes"),
        ({"side": "history", "native_id": str(uuid.uuid4()), "state": "done"}, None, "state"),
    ],
)
def test_malformed_purges_raise(item, subjects, match):
    with pytest.raises(ValueError, match=match):
        mem0_pgvector.script("python", PLAN, [{"n": 1, "op": "purge_side", **item}], subjects=subjects)


def test_purges_are_for_self_hosted_mem0_and_subjects_only_go_with_them():
    purge = {"n": 1, "op": "purge_side", "native_id": str(uuid.uuid4()), "side": "history"}
    with pytest.raises(ValueError, match="self-hosted Mem0 only"):
        mem0_platform.script("python", PLAN, [purge])
    delete = {"n": 1, "op": "delete", "native_id": str(uuid.uuid4()), "md5": "0" * 32}
    script = load(mem0_pgvector.script("python", PLAN, [delete], subjects=[{"user_id": "alice"}]))
    assert script["SUBJECTS"] == [] and script["SIDE_SQL"] == {}  # never written without a purge
    assert "alice" not in mem0_pgvector.script("python", PLAN, [delete], subjects=[{"user_id": "alice"}])


def test_an_upper_case_delete_id_is_gone_in_a_dry_run_and_mem0_stays_quiet(capsys):
    import logging

    class AnyCase(PurgingMemory):
        def get(self, memory_id: str) -> dict[str, Any] | None:
            return super().get(memory_id.lower())  # as Mem0 on pgvector: ids are uuid values

    fake = AnyCase()
    about = fake.put("about alice", user_id="alice")
    items = [
        {"n": 1, "op": "delete", "native_id": about.upper(), "md5": md5("about alice")},
        {"n": 2, "op": "purge_side", "native_id": about, "side": "history"},
    ]
    script = load(mem0_pgvector.script("python", PLAN, items))
    store = purging_store(script, fake)
    seen = []
    store.purge = lambda side, ids, apply: seen.append(logging.getLogger("mem0").level) or 5
    assert script["main"]([], store=store) == 0
    assert "item 2 purge_side history: would purge 5 history row(s)" in capsys.readouterr().out
    assert seen == [logging.CRITICAL]  # Mem0's own error logs can quote text
    assert logging.getLogger("mem0").level != logging.CRITICAL  # restored after the run
