"""Context: agent identity, run chain, source pointers, wrap_executor (issue #27, design task 25:
"Unit tests for each chain level"; design 9.2, 9.5, PC-16)."""

from __future__ import annotations

import asyncio
import contextvars
import logging
import types
from concurrent.futures import ThreadPoolExecutor

import pytest

import memvoy
from memvoy import _context, _keys

KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
HASHER = _keys.Hasher(_keys.parse_hash_key(KEY))
PRODUCER = "01JF3Q8M2N4P6R8T0V2X4Z6B8D"
CANARY = "CANARY-context-7f3a"


@pytest.fixture(autouse=True)
def _fresh_warnings():
    _context._warned.clear()
    yield
    _context._warned.clear()


def run_of(**kw):
    args = {
        "producer_id": PRODUCER,
        "agent_name": "support",
        "hasher": HASHER,
        "now": lambda: 1_797_000_123.0,
    }
    return _context.resolve_run(**dict(args, **kw))


@pytest.fixture
def otel(monkeypatch):
    """A stand-in for opentelemetry.trace with a settable current span and tracer provider."""
    state = types.SimpleNamespace(trace_id=0, service=None)

    class Ctx:
        @property
        def trace_id(self):
            return state.trace_id

        @property
        def is_valid(self):
            return state.trace_id != 0

    mod = types.ModuleType("opentelemetry.trace")
    mod.get_current_span = lambda: types.SimpleNamespace(get_span_context=Ctx)
    mod.get_tracer_provider = lambda: types.SimpleNamespace(
        resource=types.SimpleNamespace(attributes={"service.name": state.service} if state.service else {})
    )
    monkeypatch.setitem(__import__("sys").modules, "opentelemetry.trace", mod)
    return state


@pytest.fixture
def langgraph(monkeypatch):
    mod = types.ModuleType("langchain_core.runnables.config")
    mod.var_child_runnable_config = contextvars.ContextVar("child_runnable_config", default=None)
    monkeypatch.setitem(__import__("sys").modules, "langchain_core.runnables.config", mod)
    return mod.var_child_runnable_config


# ---- agent chain (design 9.2) --------------------------------------------------------------------


def test_agent_chain_each_level(otel):
    assert _context.resolve_agent(None, None) == ("unknown", "unknown")
    assert _context.resolve_agent(None, "from-env") == ("from-env", "env")
    otel.service = "billing-svc"
    assert _context.resolve_agent(None, "from-env") == ("billing-svc", "otel")
    assert _context.resolve_agent("mem0-agent", "from-env") == ("mem0-agent", "store_arg")
    with memvoy.agent("support"):
        assert _context.resolve_agent("mem0-agent", "from-env") == ("support", "context")
    assert _context.resolve_agent(None, None) == ("billing-svc", "otel")


def test_agent_chain_skips_invalid_and_default_service_names(otel):
    otel.service = "unknown_service:python"
    assert _context.resolve_agent("has space", None) == ("unknown", "unknown")


def test_agent_nesting_and_decorators():
    @memvoy.agent("inner")
    def sync_fn():
        return _context.resolve_agent(None, None)[0]

    @memvoy.agent("async-agent")
    async def async_fn():
        await asyncio.sleep(0)
        return _context.resolve_agent(None, None)[0]

    with memvoy.agent("outer"):
        assert sync_fn() == "inner"
        assert _context.resolve_agent(None, None)[0] == "outer"
        assert asyncio.run(async_fn()) == "async-agent"
    assert _context.resolve_agent(None, None)[0] == "unknown"


def test_invalid_agent_is_a_logged_no_op(caplog):
    caplog.set_level(logging.WARNING, logger="memvoy")
    with memvoy.agent(CANARY + " with spaces"):
        assert _context.resolve_agent(None, None)[0] == "unknown"
    assert len(caplog.records) == 1 and CANARY not in caplog.text


# ---- run chain (design 9.5) ----------------------------------------------------------------------


def test_run_chain_each_level(otel, langgraph):
    unattributed = run_of()
    assert unattributed == {
        "ref": f"unattributed:{PRODUCER}:support:20261211T1440Z",
        "link_source": "unattributed",
    }
    uuid, ulid = "1b4e28ba-2fa1-41d2-883f-0016d3cca427", "01JF3Q9X0M6V0KQ3T4F6Y8Z2AB"
    assert run_of(framework_ref=uuid) == {"ref": uuid, "link_source": "framework"}
    token = langgraph.set({"run_id": ulid, "configurable": {"thread_id": "t-9"}})
    assert run_of(framework_ref=uuid) == {"ref": ulid, "link_source": "framework"}
    langgraph.reset(token)
    token = langgraph.set({"configurable": {"thread_id": "t-9"}})
    assert run_of() == {"ref": HASHER.native("t-9"), "link_source": "framework"}
    otel.trace_id = 0x4BF92F3577B34DA6A3CE929D0E0E4736
    assert run_of(framework_ref="x") == {"ref": "4bf92f3577b34da6a3ce929d0e0e4736", "link_source": "otel"}
    with memvoy.run(ref="claim-chat-1") as r:
        assert r.ref == "claim-chat-1"
        assert run_of() == {"ref": "claim-chat-1", "link_source": "explicit"}
    langgraph.reset(token)


def test_unattributed_groups_per_five_minutes():
    a = run_of(now=lambda: 1_797_000_000.0)["ref"]
    b = run_of(now=lambda: 1_797_000_000.0 + 299)["ref"]
    c = run_of(now=lambda: 1_797_000_000.0 + 300)["ref"]
    assert a == b != c
    assert run_of(agent_name="other")["ref"] != run_of()["ref"]


@pytest.mark.parametrize(
    ("fw", "kept"),
    [
        ("1b4e28ba-2fa1-41d2-883f-0016d3cca427", True),  # UUID
        ("1B4E28BA-2FA1-41D2-883F-0016D3CCA427", True),  # UUID, upper case
        ("01JF3Q9X0M6V0KQ3T4F6Y8Z2AB", True),  # ULID
        ("4bf92f3577b34da6", True),  # 16 hex
        ("a" * 64, True),  # 64 hex
        ("a" * 65, False),  # too long for a hex id
        ("abcdef012345678", False),  # 15 hex
        ("jane@example.com", False),  # email-like
        ("jane.doe", False),  # name-like
        ("Jane-Doe-support-chat", False),
        ("81JF3Q9X0M6V0KQ3T4F6Y8Z2AB", False),  # not a ULID (first char > 7)
        ("4111111111111111", False),  # all digits: a card number, not a hex id
        ("1234567890123456789", False),  # all digits: account or national id
        ("01234567890123456789012345", False),  # 26 digits: ULID-shaped but all digits
        ("9" * 64, False),
        ("1b4e28ba2fa1-41d2-883f-0016d3cca427x", False),
    ],
)
def test_framework_id_kept_only_when_opaque(fw, kept):
    ref = run_of(framework_ref=fw)["ref"]
    assert ref == (fw if kept else HASHER.native(fw))


def test_free_form_framework_id_is_hashed_not_sent():
    ref = run_of(framework_ref=CANARY + " jane@example.com")["ref"]
    assert ref == HASHER.native(CANARY + " jane@example.com") and CANARY not in ref
    assert run_of(framework_ref="x" * 257)["ref"].startswith("k1:")


def test_explicit_run_generates_ulid_records_parent_and_status():
    seen = []
    _context.run_end_listeners.append(seen.append)
    try:
        with memvoy.run(name="claim-chat") as outer:
            assert len(outer.ref) == 26 and outer.parent_ref is None
            with memvoy.run() as inner:
                assert inner.parent_ref == outer.ref
            with pytest.raises(KeyError), memvoy.run() as failing:
                raise KeyError(CANARY)
        assert [r.status for r in seen] == ["ok", "error", "ok"]
        assert failing.error_class == "KeyError" and outer.name == "claim-chat"
        assert _context.current_run() is None
    finally:
        _context.run_end_listeners.remove(seen.append)


def test_cancelled_run_status():
    seen = []
    _context.run_end_listeners.append(seen.append)

    @memvoy.run()
    async def task():
        await asyncio.sleep(10)

    async def main():
        t = asyncio.create_task(task())
        await asyncio.sleep(0)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t

    try:
        asyncio.run(main())
        assert [r.status for r in seen] == ["cancelled"]
    finally:
        _context.run_end_listeners.remove(seen.append)


def test_failing_listener_does_not_break_the_run(caplog):
    def boom(run):
        raise RuntimeError(CANARY)

    _context.run_end_listeners.append(boom)
    try:
        with memvoy.run():
            pass
    finally:
        _context.run_end_listeners.remove(boom)
    assert CANARY not in caplog.text and "RuntimeError" in caplog.text


def test_invalid_run_ref_falls_back_to_ulid(caplog):
    with memvoy.run(ref="has space " + CANARY) as r:
        assert len(r.ref) == 26
    assert CANARY not in caplog.text


# ---- source pointers ------------------------------------------------------------------------------


def test_sources_nest_and_become_native_pairs():
    assert _context.resolve_sources(HASHER) == []
    with memvoy.source("acme-tickets:T-881", kind="ticket", resolver="acme-tickets"):
        with memvoy.source("acme-chat:conv/553/msg/4", kind="user_message"):
            got = _context.resolve_sources(HASHER)
        assert len(_context.resolve_sources(HASHER)) == 1
    assert got == [
        {
            "kind": "ticket",
            "ref": {"v": "acme-tickets:T-881", "h": HASHER.native("acme-tickets:T-881")},
            "resolver": "acme-tickets",
        },
        {
            "kind": "user_message",
            "ref": {"v": "acme-chat:conv/553/msg/4", "h": HASHER.native("acme-chat:conv/553/msg/4")},
        },
    ]


@pytest.mark.parametrize(
    "args",
    [
        ("", {"kind": "ticket"}),
        ("x" * 1025, {"kind": "ticket"}),
        ("ok", {"kind": "has space"}),
        ("ok", {"kind": "ticket", "resolver": "bad resolver"}),
    ],
)
def test_invalid_source_is_ignored(args):
    ref, kw = args
    with memvoy.source(ref, **kw):
        assert _context.resolve_sources(HASHER) == []


def test_sources_capped_at_64():
    from contextlib import ExitStack

    with ExitStack() as stack:
        for i in range(70):
            stack.enter_context(memvoy.source(f"s:{i}", kind="doc"))
        refs = [s["ref"]["v"] for s in _context.resolve_sources(HASHER)]
    assert len(refs) == 64 and refs[-1] == "s:69"


# ---- thread pools ---------------------------------------------------------------------------------


def test_wrap_executor_copies_context_and_plain_pool_does_not():
    def probe():
        return _context.resolve_agent(None, None)[0], [s["kind"] for s in _context.resolve_sources(HASHER)]

    with ThreadPoolExecutor(2) as raw:
        pool = memvoy.wrap_executor(raw)
        with memvoy.agent("support"), memvoy.source("t:1", kind="ticket"):
            wrapped = pool.submit(probe).result()
            mapped = list(pool.map(lambda _: probe(), range(2)))
            plain = raw.submit(probe).result()
    assert wrapped == ("support", ["ticket"]) and mapped == [wrapped, wrapped]
    assert plain == ("unknown", [])


# ---- shared scope objects (review #42-1) ------------------------------------------------------


def _shared_scopes():
    return [
        (memvoy.agent("support"), lambda: _context.resolve_agent(None, None)[0], "support"),
        (memvoy.run(ref="shared-run"), lambda: run_of()["ref"], "shared-run"),
        (memvoy.source("t:1", kind="ticket"), lambda: len(_context.resolve_sources(HASHER)), 1),
    ]


@pytest.mark.parametrize("index", [0, 1, 2], ids=["agent", "run", "source"])
def test_one_scope_object_shared_by_concurrent_tasks(index):
    scope, probe, expected = _shared_scopes()[index]

    async def handler(delay):
        with scope:
            await asyncio.sleep(delay)
            inside = probe()
        return inside

    async def main():
        return await asyncio.gather(handler(0.02), handler(0.01), handler(0))

    assert asyncio.run(main()) == [expected] * 3
    assert probe() != expected


@pytest.mark.parametrize("index", [0, 1, 2], ids=["agent", "run", "source"])
def test_one_scope_object_shared_by_two_threads(index):
    import threading

    scope, probe, expected = _shared_scopes()[index]
    inside_both = threading.Barrier(2)
    results, errors = [], []

    def worker():
        try:
            with scope:
                inside_both.wait(5)
                results.append(probe())
                inside_both.wait(5)
        except Exception as exc:  # noqa: BLE001 - collected for the assertion below
            errors.append(type(exc).__name__)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert errors == [] and results == [expected, expected]


def test_shared_run_scope_reports_each_task_its_own_run():
    seen = []
    _context.run_end_listeners.append(seen.append)
    scope = memvoy.run()

    async def handler(fail):
        with scope as r:
            await asyncio.sleep(0.01)
            if fail:
                raise KeyError("x")
            return r

    async def main():
        return await asyncio.gather(handler(False), handler(True), return_exceptions=True)

    try:
        ok_run, err = asyncio.run(main())
        assert isinstance(err, KeyError)
        statuses = {r.ref: r.status for r in seen}
        assert statuses[ok_run.ref] == "ok" and sorted(statuses.values()) == ["error", "ok"]
    finally:
        _context.run_end_listeners.remove(seen.append)


def test_exit_out_of_order_never_raises(caplog):
    a, b = memvoy.agent("a"), memvoy.agent("b")
    a.__enter__()
    b.__enter__()
    a.__exit__(None, None, None)  # wrong order: logged, not raised; "b" stays in force
    assert _context.resolve_agent(None, None)[0] == "b"
    b.__exit__(None, None, None)
    assert _context.resolve_agent(None, None)[0] == "unknown"  # back to the value before "a"
    memvoy.agent("c").__exit__(None, None, None)  # exit without enter
    assert "scope exit" in caplog.text


def test_invalid_input_warns_once_per_kind(caplog):
    caplog.set_level(logging.WARNING, logger="memvoy")
    for _ in range(50):
        with memvoy.agent("bad name"):
            pass
        with memvoy.source("", kind="ticket"):
            pass
    assert len(caplog.records) == 2


def test_context_copy_carries_scopes_into_a_thread():
    import threading

    out = []
    with memvoy.agent("support"):
        ctx = memvoy.context.copy()
    t = threading.Thread(target=ctx.run, args=(lambda: out.append(_context.resolve_agent(None, None)[0]),))
    t.start()
    t.join(5)
    assert out == ["support"]


def test_generator_functions_get_no_context_documented():
    """Decorators cover plain and async functions only (documented on _Scope)."""

    @memvoy.agent("gen")
    def gen():
        yield _context.resolve_agent(None, None)[0]

    assert list(gen()) == ["unknown"]
