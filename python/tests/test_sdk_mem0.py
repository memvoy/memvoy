"""Mem0 Memory / AsyncMemory subclasses (issue #28, design 9.3; criterion 2: return values unchanged;
criterion 19: model fields present). Mem0's own methods are replaced by fakes so no LLM, embedder or
database is needed; the subclasses call them through super() exactly as they call the real ones."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import threading
import types
from pathlib import Path

import mem0
import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import memvoy
from memvoy import _capabilities, _config, _context, _events, _keys, _producer
from memvoy.mem0 import AsyncMemory, Memory

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas" / "v2"  # what the SDK builds; also checked as sent to a v1 collector
KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
HASHER = _keys.Hasher(_keys.parse_hash_key(KEY))
CANARY = "CANARY-mem0-7f3a"
USER = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
RUN = "01JF3Q9X0M6V0KQ3T4F6Y8Z2AB"
MEM_ID = "7b1c0e4e-3c55-4b8e-9d3c-2f8a6d4c1e90"


def _batch_validator(version: int) -> Draft202012Validator:
    root = ROOT / "schemas" / f"v{version}"
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(root.rglob("*.json"))]
    reg = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
    return Draft202012Validator(json.loads((root / "batch.json").read_text("utf-8")), registry=reg)


BATCH, BATCH_V1 = _batch_validator(2), _batch_validator(1)
ENVELOPE = json.loads((ROOT / "testdata/schemas/batch/valid-heartbeat.json").read_text("utf-8"))


class FakeProducer:
    id = "01JF3Q8M2N4P6R8T0V2X4Z6B8D"
    access = None  # no F2 rules: the guard records nothing

    def __init__(self) -> None:
        self.events: list[dict] = []

    def capture(self, event: dict, finish=None, size: int = 0) -> None:
        if finish is not None:
            finish(event)  # the real producer runs this on its sender thread
        self.events.append(json.loads(json.dumps(event)))  # what orjson would serialize


@pytest.fixture
def producer(monkeypatch):
    for k, v in {"MEMVOY_ENDPOINT": "https://c.test", "MEMVOY_TOKEN": "t", "MEMVOY_HMAC_KEY": KEY}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("MEMVOY_SOURCE_METADATA_KEY", "source_ref")
    monkeypatch.delenv("MEMVOY_AGENT", raising=False)
    _config.reset_for_tests()
    _config.load()
    fake = FakeProducer()
    monkeypatch.setattr(_producer, "get", lambda settings: fake)
    monkeypatch.setattr(_producer, "_producers", {None: fake})
    _events._seen_runs.clear()
    yield fake
    _config.reset_for_tests()


def valid(events: list[dict]) -> None:
    """Every captured event, numbered as the producer would, validates inside a v2 batch, and as the
    producer sends it to a collector that accepts only v1 (`_capabilities.V1`), inside a v1 batch."""
    numbered = [(i, json.dumps(dict(e, seq=i)).encode()) for i, e in enumerate(events)]
    omitter = _capabilities.Omitter()
    omitter.plan = _capabilities.V1
    for version, validator, sent in ((2, BATCH, numbered), (1, BATCH_V1, omitter.apply(numbered).events)):
        batch = copy.deepcopy(ENVELOPE)
        batch["schema_version"] = version
        batch["events"] = [json.loads(raw) for _, raw in sent]
        batch["batch"].update(seq_from=0, seq_to=len(events) - 1, highest_seq_assigned=len(events) - 1)
        validator.validate(batch)


def config() -> types.SimpleNamespace:
    return types.SimpleNamespace(
        llm=types.SimpleNamespace(provider="ollama", config={"model": "qwen2.5:3b"}),
        embedder=types.SimpleNamespace(provider="ollama", config={"model": "nomic-embed-text"}),
        vector_store=types.SimpleNamespace(
            provider="pgvector", config={"host": "db", "collection_name": "memories"}
        ),
    )


def make(cls):
    m = cls.__new__(cls)  # skip Mem0's __init__ (it builds real LLM, embedder and DB clients)
    m.config = config()
    m.custom_instructions = None
    m.vector_store = types.SimpleNamespace(search=lambda *a, **kw: [])  # add wraps its search (F2)
    return m


ADD_RESULT = {
    "results": [
        {"id": MEM_ID, "memory": f"{CANARY} likes tea. Prefers green tea in the morning.", "event": "ADD"}
    ]
}


def search_result(explain: bool) -> dict:
    item = {"id": MEM_ID, "memory": f"{CANARY} likes tea", "score": 0.83, "user_id": USER}
    if explain:
        item["score_details"] = {
            "semantic_score": 0.79,
            "bm25_score": 0.12,
            "entity_boost": 0.0,
            "threshold": 0.1,
        }
    return {"results": [item]}


@pytest.fixture
def fake_mem0(monkeypatch):
    calls = []

    def add(self, messages, **kw):
        calls.append(("add", kw))
        if kw.get("metadata", {}).get("boom"):
            raise RuntimeError(CANARY + " store failure")
        return ADD_RESULT

    def search(self, query, **kw):
        calls.append(("search", kw))
        return search_result(kw.get("explain", False))

    stubs = {
        "add": add,
        "search": search,
        "get": lambda self, memory_id: {"id": memory_id, "memory": CANARY, "user_id": USER},
        "get_all": lambda self, **kw: {
            "results": [{"id": f"m-{i}", "memory": f"{CANARY} {i}"} for i in range(1005)]
        },
        "update": lambda self, memory_id, text=None, metadata=None: {
            "message": "Memory updated successfully!"
        },
        "delete": lambda self, memory_id: {"message": "Memory deleted successfully!"},
        "delete_all": lambda self, user_id=None, agent_id=None, run_id=None: {"message": "ok"},
        "reset": lambda self: None,
    }
    for name, fn in stubs.items():
        monkeypatch.setattr(mem0.Memory, name, fn)

        async def afn(self, *a, _fn=fn, **kw):
            await asyncio.sleep(0)
            return _fn(self, *a, **kw)

        monkeypatch.setattr(mem0.AsyncMemory, name, afn)
    return calls


def test_drop_in_classes():
    assert issubclass(Memory, mem0.Memory) and issubclass(AsyncMemory, mem0.AsyncMemory)
    assert Memory.from_config.__func__ is mem0.Memory.from_config.__func__  # classmethod returning cls
    assert isinstance(make(Memory), mem0.Memory)


def test_add_records_write_and_returns_the_same_object(producer, fake_mem0):
    m = make(Memory)
    messages = [
        {"role": "user", "content": f"{CANARY} I like tea. I drink green tea every morning."},
        {"role": "assistant", "content": "Noted."},
    ]
    with memvoy.source("acme-tickets:T-881", kind="ticket", resolver="acme-tickets"):
        result = m.add(
            messages,
            user_id=USER,
            agent_id="support",
            run_id=RUN,
            metadata={"category": CANARY, "source_ref": "acme-chat:conv/553/msg/4"},
        )
    assert result is ADD_RESULT
    start, write = producer.events
    valid(producer.events)
    assert start["kind"] == "run.start" and start["framework"] == "mem0"
    assert start["run"] == write["run"] == {"ref": RUN, "link_source": "framework"}
    assert write["agent"] == "support" and write["op"] == "add" and write["status"] == "ok"
    assert start["agent_source"] == write["agent_source"] == "store_arg"  # the producer's is unknown
    assert write["store"]["ref"] == memvoy.store_ref("pgvector", config().vector_store.config)
    assert write["scope"]["user_id"] == {"v": USER, "h": HASHER.native(USER)}
    first = write["inputs"][0]
    assert first["hash"] == HASHER.content(messages[0]["content"]) and first["len"] == len(
        messages[0]["content"]
    )
    assert first["fps"] == HASHER.fingerprints(messages[0]["content"])
    assert write["outputs"][0]["native_id"]["v"] == MEM_ID and write["outputs"][0]["event"] == "ADD"
    assert write["outputs"][0]["content_hash"] == HASHER.content(ADD_RESULT["results"][0]["memory"])
    assert [s["kind"] for s in write["sources"]] == ["ticket", "source_ref"]
    assert write["meta_keys"] == ["category", "source_ref"]
    assert write["model"] == {
        "llm": "ollama/qwen2.5:3b",
        "prompt_version": f"mem0-{memvoy.mem0.MEM0_VERSION}:default",
        "embedder": "ollama/nomic-embed-text",
        "store_lib_version": f"mem0ai {memvoy.mem0.MEM0_VERSION}",
    }
    assert len(write["op_id"]) == 26


def test_custom_prompt_is_hashed(producer, fake_mem0):
    make(Memory).add("hello there", user_id=USER, prompt=CANARY + " custom extraction prompt")
    assert producer.events[-1]["model"]["prompt_version"] == "custom:" + HASHER.content(
        CANARY + " custom extraction prompt"
    )


def test_store_error_is_recorded_by_class_and_reraised_unchanged(producer, fake_mem0):
    m = make(Memory)
    with pytest.raises(RuntimeError) as exc:
        m.add("x", user_id=USER, metadata={"boom": 1})
    assert CANARY in str(exc.value)  # the caller's exception is untouched
    write = producer.events[-1]
    assert write["status"] == "error" and write["error_class"] == "RuntimeError" and "outputs" not in write
    valid(producer.events)


def test_search_forces_explain_and_returns_what_the_caller_asked_for(producer, fake_mem0):
    m = make(Memory)
    filters = {"user_id": USER, "category": CANARY}
    result = m.search(CANARY + " what does the user drink", filters=filters, top_k=5)
    assert fake_mem0[-1] == ("search", {"filters": filters, "top_k": 5, "explain": True})
    assert result == search_result(explain=False)  # criterion 2 / C19: identical to an un-instrumented call
    read = producer.events[-1]
    valid(producer.events)
    assert read["kind"] == "memory.read" and read["op"] == "search" and read["reader"] == "agent"
    assert read["query_hash"] == HASHER.query(CANARY + " what does the user drink")
    assert (
        read["filters_hash"] == HASHER.filters(filters) and read["top_k"] == 5 and read["reranked"] is False
    )
    assert read["scope"] == {"user_id": {"v": USER, "h": HASHER.native(USER)}}
    assert read["results"] == [
        {
            "native_id": {"v": MEM_ID, "h": HASHER.native(MEM_ID)},
            "content_hash": HASHER.content(f"{CANARY} likes tea"),
            "rank": 1,
            "score": 0.83,
            "score_details": {"vector": 0.79, "bm25": 0.12},
        }
    ]
    assert make(Memory).search("q", filters=filters, explain=True) == search_result(explain=True)


def test_get_get_all_update_delete_delete_all_reset(producer, fake_mem0):
    m = make(Memory)
    assert m.get(MEM_ID)["id"] == MEM_ID
    assert len(m.get_all(filters={"user_id": USER})["results"]) == 1005
    m.update(MEM_ID, text="new text for this memory item")
    m.delete(MEM_ID)
    m.delete_all(user_id=USER)
    assert m.reset() is None
    events = [e for e in producer.events if e["kind"] != "run.start"]
    valid(producer.events)
    get, get_all, page_2, update, delete, delete_all, reset = events
    assert get["op"] == "get" and get["scope"]["user_id"]["v"] == USER and len(get["results"]) == 1
    assert get["total_results"] == 1 and "page" not in get
    # 1005 results: two pages of one read (schema v2 paging, memvoy#78), ranks across the whole read
    assert get_all["op"] == page_2["op"] == "get_all" and get_all["op_id"] == page_2["op_id"]
    assert (get_all["page"], page_2["page"]) == ({"index": 0, "count": 2}, {"index": 1, "count": 2})
    assert get_all["total_results"] == page_2["total_results"] == 1005
    assert len(get_all["results"]) == 1000 and len(page_2["results"]) == 5
    assert page_2["results"][0]["rank"] == 1001 and page_2["scope"] == get_all["scope"]
    assert update["op"] == "update" and update["outputs"][0]["event"] == "UPDATE"
    assert update["outputs"][0]["content_hash"] == HASHER.content("new text for this memory item")
    assert delete["outputs"] == [{"native_id": {"v": MEM_ID, "h": HASHER.native(MEM_ID)}, "event": "DELETE"}]
    assert delete_all["op"] == "delete_all" and delete_all["scope"]["user_id"]["v"] == USER
    assert reset["op"] == "reset" and reset["status"] == "ok"
    # unattributed run: one block for this producer, agent and 5 minutes
    assert {e["run"]["link_source"] for e in events} == {"unattributed"}
    assert len([e for e in producer.events if e["kind"] == "run.start"]) == 1


def test_async_memory_records_the_same_events(producer, fake_mem0):
    m = make(AsyncMemory)

    async def main():
        added = await m.add("I like green tea in the morning", user_id=USER)
        found = await m.search("tea", filters={"user_id": USER})
        await m.delete(MEM_ID)
        return added, found

    added, found = asyncio.run(main())
    assert added is ADD_RESULT and found == search_result(explain=False)
    assert [e.get("op") for e in producer.events if e["kind"] != "run.start"] == ["add", "search", "delete"]
    valid(producer.events)


def test_explicit_run_gets_run_start_and_run_end(producer, fake_mem0):
    with memvoy.agent("support"), memvoy.run(ref="claim-chat-1"):
        make(Memory).add("I like green tea in the morning", user_id=USER)
    kinds = [(e["kind"], e["run"]["link_source"]) for e in producer.events]
    assert kinds == [("run.start", "explicit"), ("memory.write", "explicit"), ("run.end", "explicit")]
    assert producer.events[-1]["status"] == "ok" and producer.events[-1]["agent"] == "support"
    valid(producer.events)


@pytest.mark.parametrize(
    ("env_agent", "context", "agent_id", "want"),
    [
        (None, None, None, ("unknown", None)),  # absent: the producer's source, unknown
        ("from-env", None, None, ("from-env", None)),  # the producer's own source, env
        ("from-env", None, "planner", ("planner", "store_arg")),
        ("from-env", "support", "planner", ("support", "context")),
        (None, "support", None, ("support", "context")),
    ],
)
def test_agent_source_is_sent_when_it_differs_from_the_producers(
    producer, fake_mem0, monkeypatch, env_agent, context, agent_id, want
):
    if env_agent is not None:
        monkeypatch.setenv("MEMVOY_AGENT", env_agent)
        _config.reset_for_tests()
        _config.load()
    with memvoy.agent(context) if context else contextlib.nullcontext(), memvoy.run(ref="claim-chat-2"):
        make(Memory).add("I like green tea", user_id=USER, **({"agent_id": agent_id} if agent_id else {}))
    assert [e["kind"] for e in producer.events] == ["run.start", "memory.write", "run.end"]
    for e in producer.events:
        assert (e["agent"], e.get("agent_source")) == want
    valid(producer.events)


def test_no_text_canary_anywhere_in_events(producer, fake_mem0, caplog):
    m = make(Memory)
    m.add([{"role": "user", "content": CANARY}], user_id=USER, metadata={"k": CANARY})
    m.search(CANARY, filters={"user_id": USER, "k": {"contains": CANARY}})
    with pytest.raises(RuntimeError):
        m.add(CANARY, user_id=USER, metadata={"boom": CANARY})
    m.update(MEM_ID, text=CANARY)
    blob = json.dumps(producer.events)
    assert CANARY not in blob and CANARY not in caplog.text


def test_disabled_sdk_is_a_pure_pass_through(monkeypatch, fake_mem0):
    monkeypatch.setenv("MEMVOY_DISABLED", "1")
    _config.reset_for_tests()
    fake = FakeProducer()
    monkeypatch.setattr(_producer, "get", lambda s: fake)
    try:
        assert make(Memory).add("hello", user_id=USER) is ADD_RESULT
        assert make(Memory).search("q", filters={"user_id": USER}) == search_result(explain=False)
        assert fake_mem0[-1] == ("search", {"filters": {"user_id": USER}})  # no forced explain (#45-4)
        assert fake.events == []
    finally:
        _config.reset_for_tests()


def test_capture_failure_never_reaches_the_caller(producer, fake_mem0, monkeypatch, caplog):
    def boom(*a, **k):
        raise KeyError(CANARY)

    monkeypatch.setattr(memvoy.mem0, "_store", boom)
    monkeypatch.setattr(_events, "_warned_failure", False)
    before = _events.failures
    assert make(Memory).add("hello", user_id=USER) is ADD_RESULT
    assert _events.failures == before + 1 and "KeyError" in caplog.text and CANARY not in caplog.text


def test_run_end_not_sent_for_runs_without_memory_activity(producer):
    with memvoy.run():
        pass
    assert producer.events == []
    assert _context.current_run() is None


def test_p1_basic_p99_overhead_under_1ms(monkeypatch):
    """Basic P1 check (design 9.9; the full harness is #32): with the store call stubbed to return at
    once, what remains is the SDK's own caller-thread work, through a real (unstarted) Producer."""
    import time

    for k, v in {
        "MEMVOY_ENDPOINT": "http://127.0.0.1:9",
        "MEMVOY_TOKEN": "t",
        "MEMVOY_HMAC_KEY": KEY,
    }.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("MEMVOY_QUEUE_EVENTS", "10000000")
    _config.reset_for_tests()
    settings = _config.load()
    real = _producer.Producer(settings)  # never started: no sender thread, no network
    monkeypatch.setattr(_producer, "_producers", {None: real})
    monkeypatch.setattr(mem0.Memory, "add", lambda self, messages, **kw: ADD_RESULT)
    monkeypatch.setattr(mem0.Memory, "search", lambda self, q, **kw: search_result(kw.get("explain", False)))
    m = make(Memory)
    messages = [
        {"role": "user", "content": "I really like green tea. I drink it every morning before work."},
        {"role": "assistant", "content": "Got it, I will remember that you prefer green tea."},
    ]
    line = "Note {}: I really like green tea and drink it every morning before work."
    sentences = [line.format(i) for i in range(110)]
    long_input = " ".join(sentences)  # ~8 KB, ~110 sentences: hashed on the sender thread (review #45-1)
    assert 7_500 < len(long_input) <= 8_192
    try:
        for call in (
            lambda: m.add(messages, user_id=USER),
            lambda: m.add(long_input, user_id=USER),
            lambda: m.add([{"role": "user", "content": long_input[:2048]}] * 4, user_id=USER),
            lambda: m.search("tea", filters={"user_id": USER}),
        ):
            p99s = []
            for _ in range(5):  # best of five rounds: a shared, loaded CI box can stall a round
                samples = []
                for _ in range(2000):
                    t0 = time.perf_counter()
                    call()
                    samples.append(time.perf_counter() - t0)
                    if len(real._queue) >= 100:  # the sender's share of the work is not timed here
                        real._queue.clear()
                        real._deferred_chars = 0
                samples.sort()
                p99s.append(samples[int(len(samples) * 0.99)])
            assert min(p99s) < 0.001
    finally:
        _config.reset_for_tests()


def test_reused_explicit_run_ref_gets_a_new_run_start(producer, fake_mem0):
    """Review #45-3: run.end forgets the run, so the next run with the same ref starts again."""
    for _ in range(2):
        with memvoy.run(ref="req-42"):
            make(Memory).add("hello", user_id=USER)
    assert [e["kind"] for e in producer.events] == ["run.start", "memory.write", "run.end"] * 2


def test_run_start_precedes_every_event_of_its_run_under_races(producer, fake_mem0):
    """Review #45-2: run.start is queued under the seen-runs lock, so no racing event comes first."""
    m = make(Memory)
    for r in range(60):
        barrier = threading.Barrier(8)

        def call(r: int = r, barrier: threading.Barrier = barrier) -> None:
            barrier.wait()
            m.add("hello", user_id=USER, run_id=f"race-{r}")

        threads = [threading.Thread(target=call) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    for r in range(60):
        kinds = [e["kind"] for e in producer.events if e["run"]["ref"] == HASHER.native(f"race-{r}")]
        assert kinds and kinds[0] == "run.start" and kinds.count("run.start") == 1, kinds


def test_rejected_ids_stay_off_the_wire(producer, fake_mem0, monkeypatch):
    """Review #45-5: on error the caller's memory_id may be free text: no outputs are recorded."""

    def reject(self, memory_id, *a, **kw):
        raise ValueError("bad id")

    monkeypatch.setattr(mem0.Memory, "update", reject)
    monkeypatch.setattr(mem0.Memory, "delete", reject)
    m = make(Memory)
    for call in (lambda: m.update(CANARY + " call the bank", text="x"), lambda: m.delete(CANARY + " note")):
        with pytest.raises(ValueError):
            call()
    writes = [e for e in producer.events if e["kind"] == "memory.write"]
    assert [(e["op"], e["status"], "outputs" in e) for e in writes] == [
        ("update", "error", False),
        ("delete", "error", False),
    ]
    assert CANARY not in json.dumps(producer.events)
    valid(producer.events)


def test_scope_values_are_stripped_like_mem0(producer, fake_mem0):
    """Review #45-6: Mem0 strips entity ids, so " u1 " and "u1" are one native id."""
    m = make(Memory)
    m.add("hello", user_id=" u1 ")
    m.search("q", filters={"user_id": "u1 "})
    m.delete_all(user_id="\tu1")
    assert [e["scope"]["user_id"]["v"] for e in producer.events if "scope" in e] == ["u1"] * 3


def test_reranked_only_with_a_configured_reranker(producer, fake_mem0):
    """Review #45 nit: rerank=True without a reranker is not a rerank."""
    m = make(Memory)
    m.search("q", filters={"user_id": USER}, rerank=True)
    m.reranker = object()
    m.search("q", filters={"user_id": USER}, rerank=True)
    assert [e["reranked"] for e in producer.events if e["kind"] == "memory.read"] == [False, True]


def test_sender_side_hashing_hands_over_the_gil_every_pace_interval(monkeypatch):
    """P1 (DECISIONS 2026-12-15): the sender releases the GIL (sleep(0)) once PACE_S has passed, also
    inside one long text, so an agent thread resuming after I/O waits about PACE_S, not a 5 ms switch
    interval per handover. bench_sdk_overhead measures the wait and the throughput it costs."""
    clock = iter(range(10**9))  # each perf_counter() call is 1 ms later
    monkeypatch.setattr(_events, "_paced_at", 0.0)  # earlier tests paced on the real clock
    monkeypatch.setattr(_events.time, "perf_counter", lambda: next(clock) / 1000)
    sleeps: list[float] = []
    monkeypatch.setattr(_events.time, "sleep", sleeps.append)
    hasher = _keys.Hasher(_keys.parse_hash_key(KEY))
    jobs = _events.TextJobs(hasher)
    long_text = " ".join(f"Sentence number {i} about green tea and mornings." for i in range(400))
    outs: list[dict[str, object]] = [{}, {}]
    jobs.add(long_text, outs[0])
    jobs.add("Short text, but a sentence long enough.", outs[1])
    jobs({})
    assert outs[0] == {"content_hash": hasher.content(long_text), "fps": hasher.fingerprints(long_text)}
    assert len(outs[0]["fps"]) == 256 and "fps" in outs[1]
    assert sleeps and set(sleeps) == {0}
    assert len(sleeps) > 100  # within the long text (256 sentences scanned), not only between texts

    sleeps.clear()
    monkeypatch.setattr(_events.time, "perf_counter", lambda: 5.0)  # no time passes
    _events._paced_at = 0.0
    jobs({})
    assert sleeps == [0]  # the first call after PACE_S hands over once, then no more


def test_a_result_whose_store_returned_no_text_is_recorded_without_a_content_hash(
    producer, fake_mem0, monkeypatch
):
    """Schema v2 (memvoy#78): such a result is still recorded; v1 could not, so it was skipped (and a
    collector that accepts only v1 still gets it left out: `valid` checks that form too)."""
    rows = [{"id": "m-0", "memory": "green tea"}, {"id": "m-1", "memory": None}, {"id": "m-2"}, "junk"]
    monkeypatch.setattr(mem0.Memory, "get_all", lambda self, **kw: {"results": rows})
    make(Memory).get_all(filters={"user_id": USER})
    (read,) = [e for e in producer.events if e["kind"] == "memory.read"]
    valid(producer.events)
    assert [r["rank"] for r in read["results"]] == [1, 2, 3] and read["total_results"] == 3
    assert read["results"][0]["content_hash"] == HASHER.content("green tea")
    assert "content_hash" not in read["results"][1] and "content_hash" not in read["results"][2]
    assert "fps" not in json.dumps(read)  # reads carry content hashes only


def test_a_read_past_the_page_limit_counts_every_result_and_its_missing_pages_show(
    producer, fake_mem0, monkeypatch
):
    """Past MAX_READ_PAGES pages the rest is not sent but counted: page.count and total_results say how
    long the read was, so the missing pages are a gap in that read, never a smaller read."""
    import memvoy.mem0 as hooks

    monkeypatch.setattr(hooks, "MAX_RESULTS", 3)
    monkeypatch.setattr(hooks, "MAX_READ_PAGES", 2)
    rows = [{"id": f"m-{i}", "memory": f"text {i}"} for i in range(10)] + ["junk", {"id": ""}]
    monkeypatch.setattr(mem0.Memory, "get_all", lambda self, **kw: {"results": rows})
    make(Memory).get_all(filters={"user_id": USER})
    pages = [e for e in producer.events if e["kind"] == "memory.read"]
    assert [p["page"] for p in pages] == [{"index": 0, "count": 4}, {"index": 1, "count": 4}]
    assert {p["total_results"] for p in pages} == {10} and len({p["op_id"] for p in pages}) == 1
    assert [r["rank"] for p in pages for r in p["results"]] == [1, 2, 3, 4, 5, 6]
