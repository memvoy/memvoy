"""memvoy.action() and the tool.action builder (memvoy._actions; task a2b08964, Maruf ask 27ab1934 A).

Every captured event validates inside a v2 batch and, as sent to a v1-only collector, inside a v1 batch.
Raw arguments never leave the host (canary), and the wrapped code's results and exceptions are unchanged.
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
import time
import types
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import memvoy
from memvoy import _actions, _capabilities, _config, _context, _events, _keys, _producer

ROOT = Path(__file__).resolve().parents[2]
KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
HASHER = _keys.Hasher(_keys.parse_hash_key(KEY))
CANARY = "CANARY-action-5c1e"


def _validator(version: int) -> Draft202012Validator:
    root = ROOT / "schemas" / f"v{version}"
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(root.rglob("*.json"))]
    reg = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
    return Draft202012Validator(json.loads((root / "batch.json").read_text("utf-8")), registry=reg)


BATCH, BATCH_V1 = _validator(2), _validator(1)
ENVELOPE = json.loads((ROOT / "testdata/schemas/batch/valid-heartbeat.json").read_text("utf-8"))


class FakeProducer:
    id = "01JF3Q8M2N4P6R8T0V2X4Z6B8D"
    access = None

    def __init__(self) -> None:
        self.events: list[dict] = []
        self.deferred = 0

    def capture(self, event: dict, finish=None, size: int = 0) -> None:
        if finish is not None:
            self.deferred += 1
            finish(event)  # the real producer runs this on its sender thread
        self.events.append(json.loads(json.dumps(event)))


@pytest.fixture
def producer(monkeypatch):
    for k, v in {"MEMVOY_ENDPOINT": "https://c.test", "MEMVOY_TOKEN": "t", "MEMVOY_HMAC_KEY": KEY}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("MEMVOY_AGENT", "support")
    _config.reset_for_tests()
    _config.load()
    fake = FakeProducer()
    monkeypatch.setattr(_producer, "get", lambda settings: fake)
    monkeypatch.setattr(_producer, "_producers", {None: fake})
    _events._seen_runs.clear()
    yield fake
    _config.reset_for_tests()


def valid(events: list[dict]) -> None:
    numbered = [(i, json.dumps(dict(e, seq=i)).encode()) for i, e in enumerate(events)]
    omitter = _capabilities.Omitter()
    omitter.plan = _capabilities.V1
    for version, validator, sent in ((2, BATCH, numbered), (1, BATCH_V1, omitter.apply(numbered).events)):
        batch = copy.deepcopy(ENVELOPE)
        batch["schema_version"] = version
        batch["events"] = [json.loads(raw) for _, raw in sent]
        batch["batch"].update(seq_from=0, seq_to=len(events) - 1, highest_seq_assigned=len(events) - 1)
        validator.validate(batch)


def actions(p: FakeProducer) -> list[dict]:
    return [e for e in p.events if e["kind"] == "tool.action"]


# --- public API ---------------------------------------------------------------------------------------


def test_with_block_in_a_run(producer):
    args = {"ticket": CANARY, "priority": 2}
    with memvoy.run() as r, memvoy.action("escalate_ticket", args=args) as step:
        assert isinstance(step, _actions.Action)
        args["ticket"] = "changed inside the block"  # the hash is of the arguments at the start
    (event,) = actions(producer)
    assert event["action"] == "tool_call" and event["name"] == "escalate_ticket" and event["status"] == "ok"
    assert event["run"] == {"ref": r.ref, "link_source": "explicit"}
    assert event["agent"] == "support"
    assert event["started_at"] <= event["ended_at"]
    assert event["args_hash"] == HASHER.args({"ticket": CANARY, "priority": 2})
    assert "span_id" not in event
    assert CANARY not in json.dumps(producer.events)  # raw arguments never leave the host
    assert producer.deferred == 1  # args are hashed by the sender's finish step
    valid(producer.events)


def test_with_block_error_is_reraised(producer):
    with pytest.raises(KeyError, match="boom"), memvoy.action("send_email", kind="output"):
        raise KeyError("boom")
    (event,) = actions(producer)
    assert event["status"] == "error" and event["action"] == "output" and "args_hash" not in event
    assert producer.deferred == 0  # nothing to hash: serialized at once
    valid(producer.events)


def test_bare_decorator_uses_the_function_name(producer):
    @memvoy.action
    def lookup_order(order_id: str) -> dict:
        return {"id": order_id}

    assert lookup_order(CANARY) == {"id": CANARY}
    assert lookup_order.__name__ == "lookup_order"
    (event,) = actions(producer)
    assert event["name"] == "lookup_order" and "args_hash" not in event  # hash_args is opt-in
    valid(producer.events)


def test_decorator_hash_args_binds_by_name_without_self(producer):
    class Tools:
        @memvoy.action("crm.lookup", hash_args=True)
        def lookup(self, customer_id: str, limit: int = 5) -> int:
            return limit

    t = Tools()
    assert t.lookup(CANARY) == 5
    assert t.lookup(customer_id=CANARY, limit=5) == 5
    first, second = actions(producer)
    assert first["args_hash"] == second["args_hash"] == HASHER.args({"customer_id": CANARY, "limit": 5})
    assert CANARY not in json.dumps(producer.events)
    valid(producer.events)


def test_async_decorator_and_cancellation(producer):
    @memvoy.action(kind="handoff")
    async def to_billing() -> str:
        await asyncio.sleep(0)
        return "ok"

    @memvoy.action()
    async def slow() -> None:
        await asyncio.sleep(10)

    async def main() -> None:
        assert await to_billing() == "ok"
        task = asyncio.ensure_future(slow())
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    handoff, cancelled = actions(producer)
    assert (handoff["name"], handoff["action"], handoff["status"]) == ("to_billing", "handoff", "ok")
    assert (cancelled["name"], cancelled["status"]) == ("slow", "error")
    valid(producer.events)


def test_decorated_function_reraises_and_keeps_result_types(producer):
    @memvoy.action("parse")
    def parse(x: str) -> int:
        return int(x)

    assert parse("7") == 7
    with pytest.raises(ValueError):
        parse("x")
    assert [e["status"] for e in actions(producer)] == ["ok", "error"]


def test_nested_and_reentered_steps(producer):
    step = memvoy.action("retry")
    with step, memvoy.action("inner"), step:
        pass
    assert [e["name"] for e in actions(producer)] == ["retry", "inner", "retry"]


def test_otel_span_id(producer, monkeypatch):
    ctx = types.SimpleNamespace(
        is_valid=True, span_id=0x00F067AA0BA902B7, trace_id=0x4BF92F3577B34DA6A3CE929D0E0E4736
    )
    span = types.SimpleNamespace(get_span_context=lambda: ctx)
    fake_trace = types.SimpleNamespace(get_current_span=lambda: span, get_tracer_provider=lambda: None)
    monkeypatch.setitem(sys.modules, "opentelemetry.trace", fake_trace)
    with memvoy.action("lookup"):
        pass
    (event,) = actions(producer)
    assert event["span_id"] == "00f067aa0ba902b7"
    valid(producer.events)


@pytest.mark.parametrize(
    "name,kind",
    [
        ("has space", "tool_call"),
        ("", "tool_call"),
        ("x" * 129, "tool_call"),
        ("ok", "thinking"),
        (None, "tool_call"),
    ],
)
def test_invalid_input_records_nothing_and_never_raises(producer, name, kind):
    with memvoy.action(name, kind=kind):
        pass

    @memvoy.action(name, kind=kind) if name is not None else memvoy.action(kind=kind)
    def f() -> int:
        return 1

    assert f() == 1
    names = [e["name"] for e in actions(producer)]
    assert names == (["f"] if name is None and kind == "tool_call" else [])


def test_generator_functions_are_left_unwrapped(producer):
    def gen():
        yield 1

    assert memvoy.action(gen) is gen
    assert list(gen()) == [1] and actions(producer) == []


def test_large_or_unencodable_args_leave_out_args_hash(producer):
    for name, args in (
        ("big", list(range(_actions.MAX_ARGS_NODES + 1))),
        ("big_nested", [[i] for i in range(_actions.MAX_ARGS_NODES)]),
        ("deep", json.loads("[" * 40 + "]" * 40)),
        ("inf", {"x": float("inf")}),
        ("objects", {"conn": object(), "n": 1}),
        ("bytes", {"blob": b"\x00"}),
        ("set", {"tags": {"a"}}),
        ("int_keys", {1: "a"}),
    ):
        with memvoy.action(name, args=args):
            pass
    events = {e["name"]: e for e in actions(producer)}
    assert "args_hash" not in events["big"] and "args_hash" not in events["deep"]
    assert "args_hash" not in events["big_nested"]
    assert "args_hash" not in events["inf"]
    for name in ("objects", "bytes", "set", "int_keys"):
        assert "args_hash" not in events[name], name
    valid(producer.events)


def test_different_objects_never_share_an_args_hash(producer):
    """An equal args_hash reads as "same arguments" on the Trace page: values JSON cannot hold get none."""

    class Order:
        def __init__(self, ref: str) -> None:
            self.ref = ref

    @memvoy.action("place", hash_args=True)
    def place(order: Order, qty: int = 1) -> str:
        return order.ref

    assert place(Order("A")) == "A" and place(Order("B")) == "B"
    assert all("args_hash" not in e for e in actions(producer))


def test_huge_args_are_rejected_before_any_scan(producer):
    huge_list, huge_dict = list(range(1_000_000)), {str(i): i for i in range(1_000_000)}
    for args in ({"ids": huge_list}, huge_list, {"m": huge_dict}):
        started = time.perf_counter()
        assert _actions.snapshot(args) is _actions._NO_ARGS
        assert time.perf_counter() - started < 0.001  # a full scan of 1M values takes tens of ms


def test_stored_action_from_two_threads_pairs_each_end_with_its_start(producer):
    """A enters, then B; A ends first. Each event keeps its own thread's start time and status."""
    import threading

    step = memvoy.action("shared")
    a_in, b_in, a_out = threading.Event(), threading.Event(), threading.Event()

    def thread_a() -> None:
        with step:
            a_in.set()
            b_in.wait()

    def thread_b() -> None:
        a_in.wait()
        time.sleep(0.002)  # B starts strictly later than A
        try:
            with step:
                b_in.set()
                a_out.wait()
                raise ValueError
        except ValueError:
            pass

    threads = [threading.Thread(target=thread_a), threading.Thread(target=thread_b)]
    for t in threads:
        t.start()
    threads[0].join()
    a_out.set()
    threads[1].join()
    ok, error = sorted(actions(producer), key=lambda e: e["status"] != "ok")
    assert (ok["status"], error["status"]) == ("ok", "error")
    assert ok["started_at"] < error["started_at"]  # A's start ends as "ok"; B's as "error"


def test_exit_in_another_context_still_records_the_step(producer):
    """FastAPI's contextmanager_in_threadpool runs a sync yield dependency's enter and exit in separate
    copied contexts, each on a pool thread: the step must still be recorded, exactly once."""
    import contextvars
    from concurrent.futures import ThreadPoolExecutor

    step = memvoy.action("dep")
    with ThreadPoolExecutor(2) as pool:
        pool.submit(contextvars.copy_context().run, step.__enter__).result()
        pool.submit(contextvars.copy_context().run, step.__exit__, ValueError, ValueError(), None).result()
    assert [e["status"] for e in actions(producer)] == ["error"]

    # Entered here, ended in a copy: the stale entry left here must not end a later step twice.
    step.__enter__()
    contextvars.copy_context().run(step.__exit__, None, None, None)
    with step:
        pass
    step.__exit__(None, None, None)  # nothing open: records nothing
    assert [e["status"] for e in actions(producer)] == ["error", "ok", "ok"]
    assert step._open == [] and _actions._open.get() == ()


def test_scalar_args_warn_once_and_record_the_step_without_args_hash(producer, monkeypatch, caplog):
    monkeypatch.setattr(_context, "_warned", set())
    for args in ("T-1", 42, None):
        with memvoy.action("escalate_ticket", args=args):
            pass
    _actions.record("crm.lookup", started_at=1.0, ended_at=2.0, args="T-1")
    events = actions(producer)
    assert len(events) == 4 and all("args_hash" not in e for e in events)
    assert caplog.text.count("action args (pass a dict or list)") == 1
    with memvoy.action("escalate_ticket", args={"ticket": "T-1"}):  # the dict form still hashes
        pass
    assert actions(producer)[-1]["args_hash"] == HASHER.args({"ticket": "T-1"})
    valid(producer.events)


def test_decorator_ignores_args_with_a_warning(producer, monkeypatch, caplog):
    monkeypatch.setattr(_context, "_warned", set())

    @memvoy.action("f", args={"x": 1})
    def f() -> int:
        return 1

    assert f() == 1
    (event,) = actions(producer)
    assert "args_hash" not in event
    assert "args= on a decorator" in caplog.text


def test_disabled_sdk_is_a_pass_through(monkeypatch):
    monkeypatch.delenv("MEMVOY_ENDPOINT", raising=False)
    _config.reset_for_tests()
    _config.load()
    try:

        @memvoy.action(hash_args=True)
        def f(x: int) -> int:
            return x + 1

        with memvoy.action("anything", args={"a": 1}):
            assert f(1) == 2
        assert _actions.begin("anything") is None
    finally:
        _config.reset_for_tests()


def test_caller_thread_cost(producer):
    """Loose guard for the 1 ms p99 caller budget; bench numbers are in the PR. Median, since a loaded CI
    runner makes any single call's time noisy."""
    # The real producer only queues here: serialization and args_hash run on the sender thread.
    producer.capture = lambda event, finish=None, size=0: None
    args = {"ticket": "T-1", "items": list(range(50))}
    big = {"rows": [{"id": i, "v": "x"} for i in range(80)]}  # near MAX_ARGS_NODES
    for a in (args, big):
        times = []
        for _ in range(200):
            started = time.perf_counter()
            with memvoy.action("step", args=a):
                pass
            times.append(time.perf_counter() - started)
        times.sort()
        assert times[len(times) // 2] < 0.0005


# --- internal: record() for framework callbacks (no public API yet) -----------------------------------


def test_record_with_caller_times(producer):
    _actions.record("crm.lookup", started_at=1_766_000_000.25, ended_at=1_766_000_001.5, args=[1, "a"])
    _actions.record("crm.lookup", started_at=2.0, ended_at=1.0)  # end before start: not recorded
    _actions.record("crm.lookup", started_at=1.0, ended_at=2.0, status="maybe")  # not recorded
    (event,) = actions(producer)
    assert event["started_at"] == "2025-12-17T19:33:20.250000Z"
    assert event["ended_at"] == "2025-12-17T19:33:21.500000Z"
    assert event["args_hash"] == HASHER.args([1, "a"])
    valid(producer.events)
