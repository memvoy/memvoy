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
