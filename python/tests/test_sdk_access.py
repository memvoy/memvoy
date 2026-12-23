"""F2 enforce guard: the rules document, the guard and its wiring (board task d3653ea9; hub
specs/f2-enforce-server.md, f2-minimal-setup-server.md §3, briefs/f2-enforce-mode.md)."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import stat
import time
import types

import mem0
import pytest
from test_sdk_mem0 import HASHER, MEM_ID, USER, FakeProducer, make, valid
from test_sdk_mem0 import fake_mem0 as _fake_mem0  # noqa: F401 - fixtures, registered by their own names
from test_sdk_mem0 import producer as _mem0_producer  # noqa: F401
from test_sdk_sender import Collector, eventually
from test_sdk_sender import make as make_producer

from memvoy import _access, _detect
from memvoy._errors import AddGuardError
from memvoy.mem0 import AsyncMemory, Memory

ULID_A = "01JF6P0A1B2C3D4E5F6G7H8J9K"
ULID_B = "01JF6P0B1B2C3D4E5F6G7H8J9K"
OTHER_USER = "c0ffee00-2fa1-41d2-883f-0016d3cca427"
KID = HASHER.kid


def doc(*rules: dict, agent: str | None = "support", verified: bool = True, install: str = "detect") -> bytes:
    body = {"generated_at": "2026-12-19T09:00:00Z", "caller": {"agent": agent, "verified": verified}}
    body.update(install_mode=install, rules=[{"id": "owner", "kind": "owner", "mode": install}, *rules])
    return json.dumps(body).encode()


def relabelled(first: dict[str, list[str]], mode: str = "detect", truncated: bool = False) -> bytes:
    """A document whose owner rule lists first owners: memory -> the users it was first seen under."""
    owner: dict = {"id": "owner", "kind": "owner", "mode": mode}
    owner["first_owners"] = [
        {"target": HASHER.native(m), "owner": HASHER.native(u)} for m, us in first.items() for u in us
    ]
    if truncated:
        owner["first_owners_truncated"] = True
    body = {"generated_at": "2026-12-23T09:00:00Z", "caller": {"agent": "support", "verified": True}}
    body.update(install_mode=mode, rules=[owner])
    return json.dumps(body).encode()


def label(rid: str, mode: str, targets: list[str], scope: str = "memory", allowed: tuple = (), kids=(KID,)):
    return {"id": rid, "kind": "label", "mode": mode, "scope": scope, "kids": list(kids), "targets": targets,
            "allowed_agents": list(allowed)}  # fmt: skip


def private(rid: str, mode: str, agent: str, memories: list[str], truncated: bool = False) -> dict:
    r = {"id": rid, "kind": "agent_private", "mode": mode, "agent": agent}
    r["writers"] = [{"target": HASHER.native(m), "agent": agent} for m in memories]
    if truncated:
        r["writers_truncated"] = True
    return r


def check(body: bytes | None, *results: _access.Result, read_user: str | None = USER, required: bool = False):
    index = _access.Index(_access.parse(body) if body is not None else None, KID, required)
    return [
        None if v is None else (v.rule_id, v.mode, v.cause)
        for v in index.check(read_user, results, HASHER.native)
    ]


def res(memory: str | None = MEM_ID, user: str | None = USER) -> _access.Result:
    return _access.Result(HASHER.native(memory) if memory is not None else None, user)


# ---- the document ----------------------------------------------------------------------------------


def test_a_full_document_parses():
    writers = [{"target": HASHER.native(MEM_ID), "agent": "billing"}]
    category = {"id": "credential", "kind": "category", "category": "credential", "mode": "enforce"}
    category.update(writers=writers, writers_truncated=True)
    rules = _access.parse(
        doc(
            category,
            private(ULID_A, "enforce", "billing", [MEM_ID]),
            label(ULID_B, "detect", [HASHER.native("x")]),
        )
    )
    assert rules.caller == _access.Caller("support", True) and rules.install_mode == "detect"
    assert [r.kind for r in rules.rules] == ["owner", "category", "agent_private", "label"]
    assert rules.rules[1].writers == {HASHER.native(MEM_ID): "billing"} and rules.rules[1].truncated


@pytest.mark.parametrize(
    "body",
    [
        b"[]",
        b'{"caller": {"agent": "a", "verified": true}, "install_mode": "detect", "rules": [], "rules": []}',
        doc().replace(b'"verified": true', b'"verified": "yes"'),
        doc(install="block"),
        doc({"id": "owner", "kind": "owner", "mode": "off"}),
        doc({"id": "not-a-ulid", "kind": "label", "mode": "detect"}),
        doc({"id": "credential", "kind": "category", "category": "gov_id", "mode": "detect"}),
        doc(label(ULID_A, "detect", ["CANARY-not-a-hash"])),
        doc(label(ULID_A, "detect", [])),
        doc(label(ULID_A, "detect", [HASHER.native("x")]), label(ULID_A, "detect", [HASHER.native("y")])),
        doc(private(ULID_A, "detect", "bad agent name", [])),
        relabelled({MEM_ID: [USER]}).replace(b'"first_owners": [', b'"first_owners": {"x": ['),
        relabelled({MEM_ID: [USER]}).replace(b'"owner": "k', b'"owner": "CANARY-k'),
        relabelled({MEM_ID: [USER]}, truncated=True).replace(
            b'"first_owners_truncated": true', b'"first_owners_truncated": 1'
        ),
    ],
)
def test_a_document_off_its_shape_is_refused(body):
    with pytest.raises(_access.AccessError) as err:
        _access.parse(body)
    assert "CANARY" not in str(err.value)


def test_caps_and_unknown_kinds(monkeypatch):
    rules = _access.parse(doc({"id": "x", "kind": "geofence", "mode": "detect"}))  # a newer server's kind
    assert rules.unknown_kinds == {"geofence"} and [r.kind for r in rules.rules] == ["owner"]
    monkeypatch.setattr(_access, "MAX_RULES", 1)
    with pytest.raises(_access.AccessError):
        _access.parse(
            doc(label(ULID_A, "detect", [HASHER.native("x")]), label(ULID_B, "detect", [HASHER.native("y")]))
        )
    monkeypatch.setattr(_access, "MAX_HASHES", 1)
    with pytest.raises(_access.AccessError):
        _access.parse(doc(label(ULID_A, "detect", [HASHER.native("x"), HASHER.native("y")])))
    with pytest.raises(_access.AccessError):
        _access.parse(b" " * (_access.MAX_BYTES + 1))
    with pytest.raises(_access.AccessError):  # first owners count too
        _access.parse(relabelled({MEM_ID: [USER], "m-2": [USER]}))


# ---- the guard -------------------------------------------------------------------------------------


def test_never_fetched_runs_the_owner_rule_alone_detect_unless_required():
    other = res(user=OTHER_USER)
    assert check(None, res(), other, res(user=None)) == [
        None, ("owner", "detect", "rule"), ("owner", "detect", "unknown_owner")]  # fmt: skip
    assert check(None, other, required=True) == [("owner", "enforce", "rule")]
    assert check(None, other, read_user=None, required=True) == [None]  # not scoped to a user: no owner rule


def test_agent_private():
    rule = private(ULID_A, "enforce", "billing", [MEM_ID])
    assert check(doc(rule), res(), res("other")) == [(ULID_A, "enforce", "rule"), None]
    assert check(doc(rule, agent="billing"), res()) == [None]
    assert check(doc(rule, agent="billing", verified=False), res()) == [(ULID_A, "enforce", "rule")]
    cut = private(ULID_A, "enforce", "billing", [MEM_ID], truncated=True)
    assert check(doc(cut), res("other"), res(None)) == [(ULID_A, "enforce", "unknown_owner")] * 2
    assert check(doc(cut, agent="billing"), res("other")) == [None]


def test_label_rules_by_memory_and_by_user():
    by_memory = label(ULID_A, "enforce", [HASHER.native(MEM_ID)], allowed=("billing",))
    assert check(doc(by_memory), res(), res("other"), res(None)) == [
        (ULID_A, "enforce", "rule"), None, (ULID_A, "enforce", "unknown_owner")]  # fmt: skip
    assert check(doc(by_memory, agent="billing"), res()) == [None]
    assert check(doc(by_memory, agent="billing", verified=False), res()) == [(ULID_A, "enforce", "rule")]
    by_user = label(ULID_B, "detect", [HASHER.native(OTHER_USER)], scope="user")
    assert check(doc(by_user), res(user=OTHER_USER), res(), res(user=None), read_user=None) == [
        (ULID_B, "detect", "rule"), None, (ULID_B, "detect", "unknown_owner")]  # fmt: skip


def test_a_label_rule_without_this_sdks_key_blocks_everything_it_could_cover():
    """f2-enforce §1: kid not in the rule's kids: the SDK cannot tell, so it fails closed (key_unknown)."""
    rule = label(ULID_A, "enforce", ["k2:" + "A" * 43], kids=(2,))
    assert check(doc(rule), res(), res("other")) == [(ULID_A, "enforce", "key_unknown")] * 2
    assert check(doc(rule, agent="billing"), res()) == [(ULID_A, "enforce", "key_unknown")]
    assert check(
        doc(label(ULID_A, "enforce", ["k2:" + "A" * 43], kids=(2,), allowed=("support",))), res()
    ) == [None]


def test_one_verdict_per_result_enforce_first_then_the_lowest_rule_id():
    hit = [HASHER.native(MEM_ID)]
    body = doc(label(ULID_B, "detect", hit), label(ULID_A, "detect", hit), install="enforce")
    assert check(body, res(user=OTHER_USER)) == [("owner", "enforce", "rule")]  # enforce beats detect
    body = doc(label(ULID_B, "enforce", hit), label(ULID_A, "enforce", hit), install="enforce")
    assert check(body, res(user=OTHER_USER)) == [(ULID_A, "enforce", "rule")]  # a ULID sorts before "owner"


# ---- the document on disk ------------------------------------------------------------------------------


def test_the_document_is_kept_on_disk_and_used_at_the_next_start(tmp_path):
    os.umask(0o022)  # this host runs 077: the file mode must not depend on it
    clock = [time.time()]  # the saved document's confirmation time is its file's mtime
    path = str(tmp_path / "access-x.json")
    state = _access.State(path, KID, False, lambda: clock[0])
    assert state.rules is None and state.stale() and not state.index.enforcing
    body = doc(install="enforce")
    assert state.accept(body, '"e1"') and not state.stale()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    again = _access.State(path, KID, False, lambda: clock[0])
    assert again.rules == state.rules and again.etag == '"e1"' and again.index.enforcing
    clock[0] += _access.STALE_S + 1
    assert again.stale()  # still enforced (no lockdown); the server raises the alert
    again.confirm()
    assert not again.stale()


def test_a_refused_document_keeps_the_last_one(tmp_path, caplog):
    state = _access.State(None, KID, False)
    assert state.accept(doc(install="enforce"), None)
    assert not state.accept(b'{"CANARY": 1}', None) and not state.accept(b"{}", None)
    assert state.index.enforcing and state.status()["refused"]
    assert caplog.text.count("access rules refused") == 1 and "CANARY" not in caplog.text


# ---- the producer fetches -------------------------------------------------------------------------------


@pytest.fixture
def collector():
    c = Collector()
    yield c
    c.server.shutdown()


def test_the_producer_fetches_the_rules_with_its_kinds_and_etag(collector, tmp_path, monkeypatch):
    import test_sdk_sender

    monkeypatch.setattr(test_sdk_sender, "SPILL_DIR", str(tmp_path))
    collector.rules = doc(label(ULID_A, "enforce", [HASHER.native(MEM_ID)]))
    p = make_producer(collector)
    p.start()
    try:
        eventually(lambda: p.access is not None and p.access.rules is not None)
        assert collector.rule_gets[0]["Memvoy-Rule-Kinds"] == "owner,owner_first,agent_private,label,category"
        assert "If-None-Match" not in collector.rule_gets[0]
        p._rules_due = 0.0
        p._wake.set()
        eventually(lambda: len(collector.rule_gets) == 2)
        assert collector.rule_gets[1]["If-None-Match"] == p.access.etag  # a 304: confirmed, kept
        status = p.status()["access"]
        assert status == {
            "fetched": True,
            "stale": False,
            "refused": False,
            "unknown_kinds": [],
            "enforcing": True,
            "first_owners": 0,
            "first_owners_skipped": 0,
            "first_owners_truncated": False,
        }
        assert list(tmp_path.glob("access-*.json"))
    finally:
        p.stop()


def test_a_collector_without_the_endpoint_leaves_the_never_fetched_rules(collector, tmp_path, monkeypatch):
    import test_sdk_sender

    monkeypatch.setattr(test_sdk_sender, "SPILL_DIR", str(tmp_path))
    p = make_producer(collector)
    p.start()
    try:
        eventually(lambda: len(collector.rule_gets) == 1)
        assert p.access is not None and p.access.rules is None and p.status()["access"]["fetched"] is False
    finally:
        p.stop()


# ---- Mem0 reads ----------------------------------------------------------------------------------------


@pytest.fixture
def fake(_mem0_producer, _fake_mem0):  # noqa: F811 - the imported fixtures, requested by name
    """test_sdk_mem0's producer fixture: a FakeProducer that runs text jobs at once, Mem0 faked."""
    return _mem0_producer


def guard_with(fake: FakeProducer, body: bytes | None, required: bool = False) -> None:
    fake.access = _access.State(None, KID, required)
    if body is not None:
        assert fake.access.accept(body, None)


def search_two(monkeypatch) -> None:
    rows = [{"id": MEM_ID, "memory": "green tea", "user_id": USER},
            {"id": "m-2", "memory": "coffee", "user_id": OTHER_USER}]  # fmt: skip
    monkeypatch.setattr(mem0.Memory, "search", lambda self, q, **kw: {"results": [dict(r) for r in rows]})


@pytest.mark.parametrize("mode", ["detect", "enforce"])
def test_a_search_result_of_another_user_is_recorded_and_dropped_only_in_enforce(fake, monkeypatch, mode):
    search_two(monkeypatch)
    guard_with(fake, doc(install=mode))
    got = make(Memory).search("tea", filters={"user_id": USER})
    (read,) = [e for e in fake.events if e["kind"] == "memory.read"]
    valid(fake.events)  # blocked is v2, and left out of what a v1 collector gets
    assert [r.get("blocked") for r in read["results"]] == [
        None,
        {"rule_id": "owner", "mode": mode, "cause": "rule"},
    ]
    kept = [r["id"] for r in got["results"]]
    assert kept == ([MEM_ID] if mode == "enforce" else [MEM_ID, "m-2"])


def test_get_of_a_blocked_memory_returns_none(fake, monkeypatch):
    monkeypatch.setattr(
        mem0.Memory, "get", lambda self, memory_id: {"id": memory_id, "memory": "x", "user_id": USER}
    )
    guard_with(fake, doc(private(ULID_A, "enforce", "billing", [MEM_ID])))
    assert make(Memory).get(MEM_ID) is None
    (read,) = [e for e in fake.events if e["kind"] == "memory.read"]
    assert read["results"][0]["blocked"] == {"rule_id": ULID_A, "mode": "enforce", "cause": "rule"}
    assert make(Memory).get("not-private")["id"] == "not-private"


def test_never_fetched_and_required_enforces_the_owner_rule_from_the_first_read(fake, monkeypatch):
    search_two(monkeypatch)
    guard_with(fake, None, required=True)
    got = make(Memory).search("tea", filters={"user_id": USER})
    assert [r["id"] for r in got["results"]] == [MEM_ID]


def test_a_guard_failure_while_enforcing_drops_every_result(fake, monkeypatch, caplog):
    """Fail closed: with a rule enforcing, a guard that cannot decide must not hand results over."""
    search_two(monkeypatch)
    guard_with(fake, doc(install="enforce"))
    monkeypatch.setattr(_access.Index, "check", lambda *a: 1 / 0)
    monkeypatch.setattr("memvoy._producer.producers", lambda: [fake])
    assert make(Memory).search("tea", filters={"user_id": USER})["results"] == []
    guard_with(fake, doc(install="detect"))
    assert len(make(Memory).search("tea", filters={"user_id": USER})["results"]) == 2  # detect: unchanged


def test_without_rules_reads_are_unchanged(fake, monkeypatch):
    search_two(monkeypatch)
    got = make(Memory).search("tea", filters={"user_id": USER})  # FakeProducer.access is None
    assert len(got["results"]) == 2
    assert all("blocked" not in r for e in fake.events if e["kind"] == "memory.read" for r in e["results"])


# ---- review #144 ---------------------------------------------------------------------------------------


def test_private_writers_under_another_key_id_leave_unlisted_results_writer_unknown():
    """After a key rotation the server lists an old memory under its old kid: this SDK cannot match it,
    so an unlisted result may be the agent's (fail closed, like a cut list)."""
    rule = private(ULID_A, "enforce", "billing", ["listed"])
    rule["writers"].append({"target": f"k{KID + 1}:" + "A" * 43, "agent": "billing"})
    assert check(doc(rule), res("listed"), res("other")) == [
        (ULID_A, "enforce", "rule"), (ULID_A, "enforce", "unknown_owner")]  # fmt: skip
    assert check(doc(rule, agent="billing"), res("other")) == [None]


def test_a_document_without_the_owner_rule_applies_it_at_the_install_mode():
    body = json.dumps({"caller": {"agent": "a", "verified": True}, "install_mode": "enforce", "rules": []})
    assert check(body.encode(), res(user=OTHER_USER)) == [("owner", "enforce", "rule")]


def test_an_integer_user_filter_is_the_user_mem0_reads(fake, monkeypatch):
    """Mem0 coerces entity ids with str() (integer primary keys): filters {"user_id": 42} reads "42"."""
    rows = [{"id": "m-1", "memory": "a", "user_id": "42"}, {"id": "m-2", "memory": "b", "user_id": "43"}]
    monkeypatch.setattr(mem0.Memory, "search", lambda self, q, **kw: {"results": [dict(r) for r in rows]})
    guard_with(fake, doc(install="enforce"))
    got = make(Memory).search("x", filters={"user_id": 42})
    assert [r["id"] for r in got["results"]] == ["m-1"]


def test_a_failure_while_enforcing_also_clears_graph_relations(fake, monkeypatch):
    monkeypatch.setattr(
        mem0.Memory,
        "search",
        lambda self, q, **kw: {"results": [{"id": "m-1", "memory": "a"}], "relations": [1]},
    )
    guard_with(fake, doc(install="enforce"))
    monkeypatch.setattr(_access.Index, "check", lambda *a: 1 / 0)
    monkeypatch.setattr("memvoy._producer.producers", lambda: [fake])
    assert make(Memory).search("x", filters={"user_id": USER}) == {"results": [], "relations": []}


@pytest.mark.parametrize("required", [True, False])
def test_an_unrouted_read_is_dropped_while_blocking_is_required(collector, tmp_path, monkeypatch, required):
    """Several agent files, no default, and a read for an agent with none: no key to check it with, so
    while blocking is required (or a rule enforces) it returns nothing."""
    from test_sdk_agentfile import agents, write
    from test_sdk_agentfile import doc as agent_doc

    import memvoy
    from memvoy import _config, _events, _producer

    for k in list(os.environ):
        if k.startswith("MEMVOY_"):
            monkeypatch.delenv(k)
    env = {"XDG_CONFIG_HOME": str(tmp_path / "config"), "MEMVOY_SPILL_DIR": str(tmp_path / "spill")}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    extra = {"access_enforce": "required"} if required else {}
    write(agents(env), "support-bot.json", agent_doc(endpoint=collector.url, **extra))
    write(agents(env), "triage.json", agent_doc(agent="triage", endpoint=collector.url))
    monkeypatch.setattr(_producer, "_producers", {})
    monkeypatch.setattr(_producer, "unrouted_total", 0)
    _events._unrouted_logged.clear()
    _config.reset_for_tests()
    _config.load()
    rows = [{"id": "m-1", "memory": "a", "user_id": USER}]
    monkeypatch.setattr(mem0.Memory, "search", lambda self, q, **kw: {"results": [dict(r) for r in rows]})
    try:
        with memvoy.agent("nobody-with-a-file"):
            got = make(Memory).search("x", filters={"user_id": USER})
        assert got["results"] == ([] if required else rows)
        assert _producer.unrouted_total == 1
    finally:
        _producer.shutdown_all(2.0)
        _config.reset_for_tests()


# ---- Mem0's own search inside add (Mem0 2.0-2.2.1's real add; fails loudly if that flow changes) -------

PRIVATE_TEXT = "PRIVATE-billing-refund-note"


class Store:
    """A vector store: Mem0's add searches it (Phase 1) and shows each payload's data to the LLM."""

    def __init__(self) -> None:
        self.searches: list[dict] = []
        self.rows = [(MEM_ID, PRIVATE_TEXT, USER), ("m-2", "likes green tea", USER)]

    def search(self, query, vectors, top_k=5, filters=None):
        self.searches.append({"top_k": top_k, "filters": filters})
        return [types.SimpleNamespace(id=i, score=0.9, payload={"data": d, "user_id": u, "hash": f"h-{i}"})
                for i, d, u in self.rows]  # fmt: skip


class Llm:
    def __init__(self) -> None:
        self.prompts: list[str] = []

    def generate_response(self, messages, response_format=None):
        self.prompts.append(messages[-1]["content"])
        return '{"memory": []}'  # nothing extracted: Mem0 returns before writing


class Db:
    def get_last_messages(self, scope, limit=10):
        return []

    def save_messages(self, messages, scope):
        pass


def real_add_memory(cls, store=None):
    m = make(cls)
    m.vector_store, m.llm, m.db = store or Store(), Llm(), Db()
    m.embedding_model = types.SimpleNamespace(embed=lambda text, action=None: [0.1, 0.2, 0.3])
    return m


def run_add(m, cls):
    call = m.add("I asked about a refund", user_id=USER, agent_id="support")
    return asyncio.run(call) if cls is AsyncMemory else call


@pytest.mark.parametrize("cls", [Memory, AsyncMemory])
def test_mem0_add_still_searches_the_store_and_prompts_with_its_payload_data(_mem0_producer, cls):  # noqa: F811
    """The hook's premise (Mem0 2.0-2.2.1 `_add_to_vector_store`): one vector_store.search with add's
    scope, each result's payload["data"] in the extraction prompt, and only ADD events returned. If this
    fails, Mem0 changed its add flow: the guard on add's own search must be revisited."""
    m = real_add_memory(cls)
    assert run_add(m, cls) == {"results": []}
    assert m.vector_store.searches == [{"top_k": 10, "filters": {"user_id": USER, "agent_id": "support"}}]
    (prompt,) = m.llm.prompts
    assert PRIVATE_TEXT in prompt and "likes green tea" in prompt
    source = inspect.getsource(getattr(mem0, cls.__name__)._add_to_vector_store)
    assert '"event": "ADD"' in source and '"UPDATE"' not in source and '"DELETE"' not in source


@pytest.mark.parametrize("cls", [Memory, AsyncMemory])
@pytest.mark.parametrize("mode", ["detect", "enforce"])
def test_add_hides_a_blocked_memory_from_mem0s_prompt_only_in_enforce(_mem0_producer, cls, mode):  # noqa: F811
    fake = _mem0_producer
    guard_with(fake, doc(private(ULID_A, mode, "billing", [MEM_ID])))
    m = real_add_memory(cls)
    run_add(m, cls)
    (prompt,) = m.llm.prompts
    assert (PRIVATE_TEXT in prompt) is (mode == "detect") and "likes green tea" in prompt
    (read,) = [e for e in fake.events if e["kind"] == "memory.read"]
    valid(fake.events)
    assert read["reader"] == "memory_manager" and read["op"] == "search" and read["top_k"] == 10
    assert read["scope"]["agent_id"]["v"] == "support" and read["scope"]["user_id"]["v"] == USER
    assert [r["native_id"]["v"] for r in read["results"]] == [MEM_ID, "m-2"]
    assert [r.get("blocked") for r in read["results"]] == [
        {"rule_id": ULID_A, "mode": mode, "cause": "rule"}, None]  # fmt: skip
    assert m.vector_store.search(None, None, filters={})[0].id == MEM_ID  # outside add: untouched


def test_add_shows_mem0_no_memory_of_another_user_in_enforce(_mem0_producer):  # noqa: F811
    guard_with(_mem0_producer, doc(install="enforce"))
    m = real_add_memory(Memory)
    m.vector_store.rows[1] = ("m-2", "likes green tea", OTHER_USER)  # a store that ignored the filter
    m.add("hi", user_id=USER, agent_id="support")
    assert "likes green tea" not in m.llm.prompts[0] and PRIVATE_TEXT in m.llm.prompts[0]


def test_a_guard_failure_inside_add_shows_mem0_no_memory_while_enforcing(_mem0_producer, monkeypatch):  # noqa: F811
    guard_with(_mem0_producer, doc(install="enforce"))
    monkeypatch.setattr(_access.Index, "check", lambda *a: 1 / 0)
    monkeypatch.setattr("memvoy._producer.producers", lambda: [_mem0_producer])
    m = real_add_memory(Memory)
    m.add("hi", user_id=USER, agent_id="support")
    assert PRIVATE_TEXT not in m.llm.prompts[0] and "likes green tea" not in m.llm.prompts[0]
    guard_with(_mem0_producer, doc(install="detect"))
    m.add("hi", user_id=USER, agent_id="support")
    assert PRIVATE_TEXT in m.llm.prompts[1]  # detect: unchanged


class FrozenStore(Store):
    """A store whose `search` cannot be replaced on the instance."""

    def __setattr__(self, name, value):
        if name == "search":
            raise AttributeError(name)
        super().__setattr__(name, value)


@pytest.mark.parametrize("mode", ["detect", "enforce"])
def test_a_store_that_cannot_be_guarded_refuses_add_only_while_enforcing(_mem0_producer, monkeypatch, mode):  # noqa: F811
    guard_with(_mem0_producer, doc(install=mode))
    monkeypatch.setattr("memvoy._producer.producers", lambda: [_mem0_producer])
    m = real_add_memory(Memory, FrozenStore())
    if mode == "enforce":
        with pytest.raises(AddGuardError):
            m.add("hi", user_id=USER, agent_id="support")
        assert m.vector_store.searches == [] and m.llm.prompts == []  # refused before Mem0 ran
    else:
        m.add("hi", user_id=USER, agent_id="support")
        assert PRIVATE_TEXT in m.llm.prompts[0]


def test_with_capture_off_add_leaves_the_store_untouched(monkeypatch):
    for k in list(os.environ):
        if k.startswith("MEMVOY_"):
            monkeypatch.delenv(k)
    from memvoy import _config

    _config.reset_for_tests()
    _config.load()
    try:
        m = real_add_memory(Memory)
        m.add("hi", user_id=USER, agent_id="support")
        assert "search" not in vars(m.vector_store) and PRIVATE_TEXT in m.llm.prompts[0]
    finally:
        _config.reset_for_tests()


# ---- first owners (Mem0 gaps G4b) ------------------------------------------------------------------


def test_the_owner_rules_first_owners_parse():
    (owner,) = _access.parse(relabelled({MEM_ID: [OTHER_USER, USER]}, truncated=True)).rules
    assert owner.first_owners == {HASHER.native(MEM_ID): {HASHER.native(OTHER_USER), HASHER.native(USER)}}
    assert owner.truncated
    (owner,) = _access.parse(doc()).rules  # an older server: none
    assert owner.first_owners == {} and not owner.truncated


@pytest.mark.parametrize("mode", ["detect", "enforce"])
def test_a_relabelled_memory_stays_its_first_owners(mode):
    body = relabelled({MEM_ID: [OTHER_USER]}, mode)
    # Now tagged USER, first seen under OTHER_USER: refused to USER, not to OTHER_USER; others as before.
    assert check(body, res(), res("m-2"), res("m-3", OTHER_USER)) == [
        ("owner", mode, "rule"),
        None,
        ("owner", mode, "rule"),
    ]
    assert check(body, res(), res(user=None), read_user=OTHER_USER) == [None, None]
    assert check(body, res(), read_user=None) == [None]  # not scoped to a user: no owner rule
    # Several first owners (one per key namespace): any of them.
    assert check(relabelled({MEM_ID: [OTHER_USER, USER]}, mode), res()) == [None]


def test_first_owners_under_another_key_id_are_skipped_and_counted():
    body = json.loads(relabelled({MEM_ID: [OTHER_USER], "m-2": [OTHER_USER]}))
    other_kid = f"k{KID + 1}:"
    body["rules"][0]["first_owners"][0]["target"] = (
        other_kid + body["rules"][0]["first_owners"][0]["target"].split(":")[1]
    )
    body["rules"][0]["first_owners"][1]["owner"] = (
        other_kid + body["rules"][0]["first_owners"][1]["owner"].split(":")[1]
    )
    index = _access.Index(_access.parse(json.dumps(body).encode()), KID)
    assert index.first == {} and index.first_skipped == 2
    assert check(json.dumps(body).encode(), res(), res("m-2")) == [None, None]


@pytest.mark.parametrize("mode", ["detect", "enforce"])
def test_a_search_result_relabelled_to_the_reader_is_recorded_and_dropped_only_in_enforce(
    fake, monkeypatch, mode
):
    rows = [
        {"id": MEM_ID, "memory": "tea", "user_id": USER},
        {"id": "m-2", "memory": "coffee", "user_id": USER},
    ]
    monkeypatch.setattr(mem0.Memory, "search", lambda self, q, **kw: {"results": [dict(r) for r in rows]})
    guard_with(fake, relabelled({MEM_ID: [OTHER_USER]}, mode))
    got = make(Memory).search("tea", filters={"user_id": USER})
    (read,) = [e for e in fake.events if e["kind"] == "memory.read"]
    valid(fake.events)
    assert [r.get("blocked") for r in read["results"]] == [
        {"rule_id": "owner", "mode": mode, "cause": "rule"},
        None,
    ]
    assert [r["id"] for r in got["results"]] == (["m-2"] if mode == "enforce" else [MEM_ID, "m-2"])


# ---- category rules (96e7f9eb) ---------------------------------------------------------------------------


def category(cid: str, mode: str, writers: dict[str, str] | None = None) -> dict:
    r = {"id": cid, "kind": "category", "category": cid, "mode": mode}
    r["writers"] = [{"target": HASHER.native(m), "agent": a} for m, a in (writers or {}).items()]
    return r


ALL_CATEGORIES = ("credential", "payment_card", "gov_id", "health", "finance")


def cat_check(
    body: bytes | None,
    memory: str | None,
    found: dict,
    complete: bool = True,
    own=(),
    categories=ALL_CATEGORIES,
    required=False,
):
    index = _access.Index(_access.parse(body) if body is not None else None, KID, required)
    owned = {HASHER.native(m) for m in own}
    native = HASHER.native(memory) if memory is not None else None
    verdicts = index.category_verdicts(native, categories, found, complete, owned.__contains__)
    return [(v.rule_id, v.mode, v.cause) for v in verdicts]


def test_a_category_hit_is_readable_by_its_writer_only():
    body = doc(category("credential", "enforce", {MEM_ID: "billing"}))  # caller: support (verified)
    assert cat_check(body, MEM_ID, {"credential": "high"}) == [("credential", "enforce", "rule")]
    assert cat_check(doc(category("credential", "enforce", {MEM_ID: "support"})), MEM_ID,
                     {"credential": "high"}) == []  # fmt: skip
    unverified = doc(category("credential", "enforce", {MEM_ID: "support"}), verified=False)
    assert cat_check(unverified, MEM_ID, {"credential": "high"}) == [("credential", "enforce", "rule")]
    assert cat_check(body, MEM_ID, {}) == []  # no hit, scanned in full


def test_an_unlisted_writer_is_unknown_unless_this_process_wrote_it():
    body = doc(category("gov_id", "enforce"))
    assert cat_check(body, MEM_ID, {"gov_id": "high"}) == [("gov_id", "enforce", "unknown_owner")]
    assert cat_check(body, MEM_ID, {"gov_id": "high"}, own=[MEM_ID]) == []
    assert cat_check(body, None, {"gov_id": "high"}) == [("gov_id", "enforce", "unknown_owner")]
    listed = doc(category("gov_id", "enforce", {MEM_ID: "billing"}))
    assert cat_check(listed, MEM_ID, {"gov_id": "high"}, own=[MEM_ID]) == [("gov_id", "enforce", "rule")]


def test_an_unverified_caller_never_counts_its_own_writes():
    # Spec f2-minimal-setup-server §3: a legacy multi-name token shares one producer, so another agent's
    # fresh write would otherwise read as this one's.
    body = doc(category("credential", "enforce"), verified=False)
    assert cat_check(body, MEM_ID, {"credential": "high"}, own=[MEM_ID]) == [
        ("credential", "enforce", "unknown_owner")]  # fmt: skip
    assert cat_check(body, MEM_ID, {}, complete=False, own=[MEM_ID]) == [
        ("credential", "enforce", "scan_incomplete")]  # fmt: skip
    # Never fetched: own writes still count (the built-in rules block only other agents' memories).
    assert cat_check(None, MEM_ID, {"credential": "high"}, own=[MEM_ID], required=True) == []


def test_low_hits_health_and_finance_only_detect():
    body = doc(category("payment_card", "enforce", {MEM_ID: "billing"}), category("health", "detect"),
               category("finance", "detect"))  # fmt: skip
    got = cat_check(body, MEM_ID, {"payment_card": "low", "health": "low", "finance": "low"})
    # billing, listed by the payment_card rule, is the memory's writer for every rule.
    assert got == [
        ("payment_card", "detect", "rule"),
        ("health", "detect", "rule"),
        ("finance", "detect", "rule"),
    ]
    # A category the document leaves out (a rule that is off) gives nothing.
    assert cat_check(doc(category("credential", "enforce")), MEM_ID, {"health": "low"}) == []


def test_an_incomplete_scan_fails_closed_for_the_three_blocking_categories():
    body = doc(category("credential", "enforce"), category("health", "detect"))
    assert cat_check(body, MEM_ID, {}, complete=False) == [("credential", "enforce", "scan_incomplete")]
    assert cat_check(body, MEM_ID, {"credential": "high"}, complete=False) == [
        ("credential", "enforce", "unknown_owner")]  # fmt: skip
    assert cat_check(body, MEM_ID, {}, complete=False, own=[MEM_ID]) == []


def test_writers_come_from_every_rule_under_this_key_id():
    private_rule = private(ULID_A, "detect", "support", [MEM_ID])  # lists support as MEM_ID's writer
    body = doc(category("credential", "enforce"), private_rule)
    assert cat_check(body, MEM_ID, {"credential": "high"}) == []
    foreign = category("credential", "enforce")
    foreign["writers"] = [{"target": f"k{KID + 1}:" + "A" * 43, "agent": "support"}]
    assert cat_check(doc(foreign), MEM_ID, {"credential": "high"}) == [
        ("credential", "enforce", "unknown_owner")]  # fmt: skip


@pytest.mark.parametrize("required", [False, True])
def test_never_fetched_applies_the_three_built_in_categories(required):
    mode = "enforce" if required else "detect"
    assert cat_check(None, MEM_ID, {"credential": "high", "health": "low"}, required=required) == [
        ("credential", mode, "unknown_owner")]  # fmt: skip
    index = _access.Index(None, KID, required)
    assert index.scanned(True) == (("credential", "payment_card", "gov_id") if required else ())
    assert index.enforcing is required


def test_scanned_splits_the_categories_that_can_block():
    body = doc(category("credential", "enforce"), category("gov_id", "detect"), category("health", "detect"))
    index = _access.Index(_access.parse(body), KID)
    assert index.scanned(True) == ("credential",) and index.scanned(False) == ("gov_id", "health")
    assert index.enforcing


# ---- category rules on Mem0 reads ---------------------------------------------------------------------

AWS_KEY = "AKIA" + "Q" * 15 + "2"  # an AWS access key id shape (built from parts: no real-looking literal)
SECRET = f"the deploy key is {AWS_KEY}"


def search_rows(monkeypatch, rows) -> None:
    monkeypatch.setattr(mem0.Memory, "search", lambda self, q, **kw: {"results": [dict(r) for r in rows]})


def read_events(fake) -> list[dict]:
    return [e for e in fake.events if e["kind"] == "memory.read"]


def test_a_credential_written_by_another_agent_is_dropped_in_enforce(fake, monkeypatch):
    search_rows(monkeypatch, [{"id": MEM_ID, "memory": SECRET, "user_id": USER},
                              {"id": "m-2", "memory": "likes tea", "user_id": USER}])  # fmt: skip
    guard_with(fake, doc(category("credential", "enforce", {MEM_ID: "billing"})))
    got = make(Memory).search("key", filters={"user_id": USER})
    assert [r["id"] for r in got["results"]] == ["m-2"]
    (read,) = read_events(fake)
    valid(fake.events)
    assert [r.get("blocked") for r in read["results"]] == [
        {"rule_id": "credential", "mode": "enforce", "cause": "rule"}, None]  # fmt: skip


def test_a_detect_only_category_is_checked_off_the_callers_path_and_never_drops(fake, monkeypatch):
    import memvoy.mem0 as hooks

    calls = []
    real_scan = hooks._scan
    # pace (the sender thread's GIL handover) is given only to the late, sender-thread scans.
    monkeypatch.setattr(hooks, "_scan", lambda t, c, pace=None: calls.append(pace) or real_scan(t, c, pace))
    search_rows(
        monkeypatch, [{"id": MEM_ID, "memory": SECRET + "; diagnosed with diabetes", "user_id": USER}]
    )
    guard_with(fake, doc(category("credential", "detect"), category("health", "detect")))
    got = make(Memory).search("key", filters={"user_id": USER})
    assert len(got["results"]) == 1 and calls and None not in calls
    (read,) = read_events(fake)
    # Both match; the recorded one is the lowest rule id among detect verdicts.
    assert read["results"][0]["blocked"] == {
        "rule_id": "credential",
        "mode": "detect",
        "cause": "unknown_owner",
    }


def test_a_late_verdict_joins_the_one_already_recorded_by_rule_order(fake, monkeypatch):
    search_rows(monkeypatch, [{"id": MEM_ID, "memory": "my salary and mortgage", "user_id": OTHER_USER}])
    guard_with(fake, doc(category("finance", "detect")))  # owner (detect) refuses it too: other user
    make(Memory).search("money", filters={"user_id": USER})
    (read,) = read_events(fake)
    assert read["results"][0]["blocked"] == {"rule_id": "finance", "mode": "detect", "cause": "unknown_owner"}


def test_an_agents_own_new_memory_is_readable_before_the_server_lists_it(fake, monkeypatch):
    monkeypatch.setattr(
        mem0.Memory,
        "add",
        lambda self, m, **kw: {"results": [{"id": MEM_ID, "memory": SECRET, "event": "ADD"}]},
    )
    search_rows(monkeypatch, [{"id": MEM_ID, "memory": SECRET, "user_id": USER}])
    guard_with(fake, doc(category("credential", "enforce")))
    m = make(Memory)
    assert make(Memory).search("key", filters={"user_id": USER})["results"] == []  # not written here yet
    m.add("remember the deploy key", user_id=USER, agent_id="support")
    assert [r["id"] for r in m.search("key", filters={"user_id": USER})["results"]] == [MEM_ID]
    first, last = (e for e in read_events(fake))
    assert first["results"][0]["blocked"]["cause"] == "unknown_owner" and "blocked" not in last["results"][0]


def test_own_writes_last_ten_minutes_and_keep_the_newest_ten_thousand():
    now = [0.0]
    own = _access.OwnWrites(clock=lambda: now[0])
    own.add("a")
    now[0] = _access.OWN_WRITES_S
    assert "a" in own
    now[0] += 1
    assert "a" not in own
    for i in range(_access.OWN_WRITES_MAX + 1):
        own.add(f"m{i}")
    assert "m0" not in own and "m1" in own and f"m{_access.OWN_WRITES_MAX}" in own


def test_a_result_past_the_scan_cap_fails_closed_unless_it_is_known_to_be_the_readers(fake, monkeypatch):
    long_text = "x " * (_access.READ_SCAN_MAX_CHARS // 2) + SECRET  # the key past the first 64 KB
    search_rows(monkeypatch, [{"id": MEM_ID, "memory": long_text, "user_id": USER}])
    guard_with(fake, doc(category("credential", "enforce")))
    assert make(Memory).search("key", filters={"user_id": USER})["results"] == []
    (read,) = read_events(fake)
    assert read["results"][0]["blocked"] == {
        "rule_id": "credential",
        "mode": "enforce",
        "cause": "scan_incomplete",
    }
    guard_with(fake, doc(category("credential", "enforce", {MEM_ID: "support"})))
    assert len(make(Memory).search("key", filters={"user_id": USER})["results"]) == 1  # the caller wrote it


def test_a_detector_error_on_the_callers_path_fails_closed(fake, monkeypatch):
    search_rows(monkeypatch, [{"id": MEM_ID, "memory": "likes tea", "user_id": USER}])
    guard_with(fake, doc(category("gov_id", "enforce")))
    monkeypatch.setattr(_detect, "detect", lambda *a, **k: 1 / 0)
    assert make(Memory).search("tea", filters={"user_id": USER})["results"] == []
    (read,) = read_events(fake)
    assert read["results"][0]["blocked"]["cause"] == "scan_incomplete"


def test_required_and_never_fetched_blocks_another_writers_credential_from_the_first_read(fake, monkeypatch):
    search_rows(monkeypatch, [{"id": MEM_ID, "memory": SECRET, "user_id": USER},
                              {"id": "m-2", "memory": "likes tea", "user_id": USER}])  # fmt: skip
    guard_with(fake, None, required=True)
    assert [r["id"] for r in make(Memory).search("x", filters={"user_id": USER})["results"]] == ["m-2"]


def test_adds_own_search_hides_another_writers_credential_from_mem0s_prompt(_mem0_producer):  # noqa: F811
    guard_with(_mem0_producer, doc(category("credential", "enforce", {MEM_ID: "billing"})))
    m = real_add_memory(Memory)
    m.vector_store.rows[0] = (MEM_ID, SECRET, USER)
    m.add("what is the key", user_id=USER, agent_id="support")
    assert AWS_KEY not in m.llm.prompts[0] and "likes green tea" in m.llm.prompts[0]
