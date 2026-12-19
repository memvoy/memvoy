"""F2 enforce guard: the rules document, the guard and its wiring (board task d3653ea9; hub
specs/f2-enforce-server.md, f2-minimal-setup-server.md §3, briefs/f2-enforce-mode.md)."""

from __future__ import annotations

import json
import os
import stat
import time

import mem0
import pytest
from test_sdk_mem0 import HASHER, MEM_ID, USER, FakeProducer, make, valid
from test_sdk_mem0 import fake_mem0 as _fake_mem0  # noqa: F401 - fixtures, registered by their own names
from test_sdk_mem0 import producer as _mem0_producer  # noqa: F401
from test_sdk_sender import Collector, eventually
from test_sdk_sender import make as make_producer

from memvoy import _access
from memvoy.mem0 import Memory

ULID_A = "01JF6P0A1B2C3D4E5F6G7H8J9K"
ULID_B = "01JF6P0B1B2C3D4E5F6G7H8J9K"
OTHER_USER = "c0ffee00-2fa1-41d2-883f-0016d3cca427"
KID = HASHER.kid


def doc(*rules: dict, agent: str | None = "support", verified: bool = True, install: str = "detect") -> bytes:
    body = {"generated_at": "2026-12-19T09:00:00Z", "caller": {"agent": agent, "verified": verified}}
    body.update(install_mode=install, rules=[{"id": "owner", "kind": "owner", "mode": install}, *rules])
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
        assert collector.rule_gets[0]["Memvoy-Rule-Kinds"] == "owner,agent_private,label"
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
