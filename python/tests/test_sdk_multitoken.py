"""Several agent files in one process: one producer per agent, each with its own token, hash key, sender
thread and spill files (DECISIONS 2026-12-16 Identity Q3; briefs/agent-identity-step1-note.md §3 C)."""

from __future__ import annotations

import base64
import logging
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest
from test_sdk_agentfile import KEY, TOKEN, agents, doc, write
from test_sdk_sender import BATCH, Collector

import memvoy
from memvoy import _agentfile, _config, _context, _events, _producer, _spill
from memvoy._keys import Hasher, parse_hash_key
from memvoy._ulid import new_ulid

KEY2 = (
    "mvk1.7a2b3c4d-1e2f-4a5b-8c6d-7e8f9a0b1c2d.1." + base64.b64encode(bytes(range(32))).decode()
)  # test-only
TOKEN2 = "CANARY-multitoken-triage-5d1e"
NOBODY = "CANARY-nobody.example.com"  # a valid name with no file, maybe a user id: never logged


@pytest.fixture
def collector():
    c = Collector()
    yield c
    c.server.shutdown()


@pytest.fixture
def env(tmp_path, monkeypatch):
    """The process environment, MEMVOY_* cleared: the SDK's process settings come from it."""
    for k in list(os.environ):
        if k.startswith("MEMVOY_") or k.startswith("OTEL_"):
            monkeypatch.delenv(k)
    e = {"XDG_CONFIG_HOME": str(tmp_path / "config"), "MEMVOY_SPILL_DIR": str(tmp_path / "spill")}
    e["MEMVOY_FLUSH_MS"] = "10"
    for k, v in e.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(_producer, "_producers", {})
    monkeypatch.setattr(_producer, "unrouted_total", 0)
    _events._unrouted_logged.clear()
    _events._seen_runs.clear()
    _context._ignored_sources.clear()
    _config.reset_for_tests()
    yield e
    _producer.shutdown_all(2.0)
    _config.reset_for_tests()


def two_files(env: dict[str, str], url: str = "https://memvoy.example:8443") -> None:
    write(agents(env), "support-bot.json", doc(endpoint=url))
    write(agents(env), "triage.json", doc(agent="triage", endpoint=url, token=TOKEN2, hmac_key=KEY2))


def send(call_agent: str | None = None, ref: str = "mem-1") -> None:
    """One store event the way a hook sends it: routed first, hashed with the routed file's key."""
    current = _events.active(call_agent)
    if current is None:
        return
    settings, hasher = current
    event: dict[str, object] = {
        "kind": "memory.read",
        "op_id": new_ulid(),
        "ref": _events.native(hasher, ref),
    }
    _events.emit(settings, event, call_agent=call_agent)


def reads(collector: Collector) -> dict[str, list[tuple[str, dict]]]:
    """memory.read events by the token that sent them: [(producer agent, event)]."""
    out: dict[str, list[tuple[str, dict]]] = {}
    for batch, headers in zip(collector.batches, collector.headers, strict=True):
        token = headers["Authorization"].removeprefix("Bearer ")
        for e in batch["events"]:
            if e["kind"] == "memory.read":
                out.setdefault(token, []).append((batch["producer"]["agent"], e))
    return out


# ---- finding and resolving -------------------------------------------------------------------------


def test_several_files_are_all_used_and_memvoy_agent_picks_the_default(env):
    two_files(env)
    write(agents(env), ".hidden.json", doc(agent="x"), mode=0o644)  # skipped
    found = _agentfile.find(env)
    assert found is not None and found.default is None and found.in_dir
    assert [Path(p).name for p in found.paths] == ["support-bot.json", "triage.json"]
    found = _agentfile.find({**env, "MEMVOY_AGENT": "triage"})
    assert found is not None and found.default is not None and Path(found.default).name == "triage.json"
    assert _agentfile.find({**env, "MEMVOY_AGENT": "nobody"}) is None  # no such file: the environment
    assert _agentfile.find({**env, "MEMVOY_AGENT": ".bad"}) is None


def test_more_than_max_files_is_refused(env):
    for i in range(_agentfile.MAX_FILES + 1):
        write(agents(env), f"a{i}.json", doc(agent=f"a{i}"))
    assert _config.resolve(env, {}).disabled_reason == "agent_file_too_many"


def test_each_file_is_its_own_unit(env):
    two_files(env)
    write(
        agents(env),
        "triage.json",
        doc(agent="triage", token=TOKEN2, hmac_key=KEY2, access_enforce="required"),
    )
    s = _config.resolve({**env, "MEMVOY_AGENT": "support-bot"}, {})
    assert (
        s.enabled
        and s.agent == "support-bot"
        and s.agent_pinned
        and s.token == TOKEN
        and not s.access_enforce
    )
    assert s.routing is not None and s.routing.name == "support-bot" and s.routing.default is not None
    triage = s.routing.agents["triage"]
    assert triage.enabled and triage.agent_pinned and triage.token == TOKEN2 and triage.access_enforce
    assert triage.hasher is not None and s.hasher is not None  # each file hashes with its own key
    assert triage.hasher.native("x") == Hasher(parse_hash_key(KEY2)).native("x") != s.hasher.native("x")
    assert s.routing.default.token == TOKEN and s.routing.default.routing is None
    assert TOKEN not in repr(s) and TOKEN2 not in repr(s)


def test_no_memvoy_agent_means_no_default(env, caplog):
    two_files(env)
    s = _config.resolve(env, {})
    assert not s.enabled and s.disabled_reason == "agent_file_no_default"
    assert (
        s.routing is not None
        and s.routing.default is None
        and set(s.routing.agents) == {"support-bot", "triage"}
    )
    assert "SDK disabled" not in caplog.text and "no MEMVOY_AGENT" in caplog.text


def test_one_refused_file_disables_all(env):
    two_files(env)
    write(agents(env), "triage.json", doc(agent="triage", token=TOKEN2, hmac_key=KEY2), mode=0o640)
    s = _config.resolve({**env, "MEMVOY_AGENT": "support-bot"}, {})
    assert s.disabled_reason == "agent_file_permissions" and s.routing is None
    write(agents(env), "triage.json", doc(agent="triage", endpoint="http://memvoy.example"))
    s = _config.resolve({**env, "MEMVOY_AGENT": "support-bot"}, {})
    assert s.disabled_reason == "malformed_endpoint" and s.routing is None


def test_a_token_in_env_still_wins_over_several_files(env):
    two_files(env)
    s = _config.resolve(
        {**env, "MEMVOY_ENDPOINT": "https://m.example", "MEMVOY_TOKEN": "t", "MEMVOY_HMAC_KEY": KEY}, {}
    )
    assert s.enabled and s.token == "t" and s.routing is None and not s.agent_pinned


# ---- routing -----------------------------------------------------------------------------------------


def test_routing_picks_the_file_of_the_resolved_name(env, monkeypatch):
    two_files(env)
    monkeypatch.setenv("MEMVOY_AGENT", "support-bot")
    _config.load()

    def routed(call_agent: str | None = None) -> str | None:
        current = _events.active(call_agent)
        return None if current is None else current[0].agent

    assert routed() == "support-bot"  # MEMVOY_AGENT
    assert routed("triage") == "triage"  # the store call's agent argument
    with memvoy.agent("triage"):
        assert routed() == "triage" and routed("support-bot") == "triage"  # context first (design 9.2)
    with memvoy.agent(NOBODY):
        assert routed() == "support-bot"  # no file: the default, under its name
    assert _events.active("triage")[1] is not _events.active()[1]  # type: ignore[index]
    assert _producer.unrouted_total == 0


def test_without_a_default_a_name_with_no_file_is_not_captured(env, collector, caplog):
    two_files(env, collector.url)  # the first file's producer starts to report the count
    _config.load()
    assert _events.active() is None  # "unknown": no file
    with memvoy.agent(NOBODY):
        assert _events.active() is None and _events.active() is None
    assert _events.active(NOBODY) is None
    assert _events.active("triage") is not None
    assert _producer.unrouted_total == 4 and _events.capturing()
    assert _producer.status()["unrouted"] == 4
    warnings = [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING and "no agent file" in r.getMessage()
    ]
    assert len(warnings) == 3  # once per source: unknown, context, store_arg
    assert NOBODY not in caplog.text


def envelope(b: dict) -> dict:
    """A received batch as sent, its events left out (the test events are not schema-complete)."""
    return {**{k: v for k, v in b.items() if k != "_status"}, "events": []}


def batches_of(collector: Collector, token: str) -> list[dict]:
    return [
        b
        for b, h in zip(collector.batches, collector.headers, strict=True)
        if h["Authorization"] == "Bearer " + token
    ]


def test_an_event_that_is_not_captured_is_counted_on_every_batch(env, collector, caplog):
    """Review #134 and ask d35863bb A: with no default, an event whose agent has no file is not captured
    but counted; every SDK batch of the process carries the cumulative count (`batch.unrouted`)."""
    two_files(env, collector.url)
    _config.load()
    assert "set MEMVOY_AGENT to one of: support-bot, triage" in caplog.text
    send("triage")
    assert memvoy.flush(5.0)
    send()  # "unknown": no file
    with memvoy.agent(NOBODY):
        send(ref=NOBODY)
    memvoy.shutdown(5.0)
    triage = batches_of(collector, TOKEN2)
    assert [e["kind"] for b in triage for e in b["events"]] == ["run.start", "memory.read"]
    for b in collector.batches:
        BATCH.validate(envelope(b))
    counts = [b["batch"]["unrouted"] for b in triage]
    assert counts[0] == 0 and counts[-1] == 2 and "close" in triage[-1]  # cumulative
    status = _producer.status()
    assert status["unrouted"] == 2 and set(status["agents"]) == {"support-bot", "triage"}
    assert sum("set MEMVOY_AGENT to one of" in r.getMessage() for r in caplog.records) == 3
    assert NOBODY not in caplog.text and NOBODY not in str(collector.batches)


def test_with_nothing_captured_the_first_files_producer_sends_count_only_batches(env, collector, tmp_path):
    """Ask 5d6ff746 A, memvoy#141: every call of the process unrouted. The first agent file's producer
    reports the count at once and at exit in batches with no seq fields, no events, no dropped and no
    close: it never claims a seq, so the platform records no gap."""
    two_files(env, collector.url)
    _config.load()
    send()
    collector.wait_for(lambda bs: len(bs) >= 1)  # the first unrouted event is reported at once
    with memvoy.agent(NOBODY):
        send(ref=NOBODY)
        send(ref=NOBODY)
    memvoy.shutdown(5.0)
    assert {h["Authorization"] for h in collector.headers} == {"Bearer " + TOKEN}
    for b in collector.batches:
        BATCH.validate(envelope(b))
        assert b["events"] == [] and "close" not in b and b["producer"]["agent"] == "support-bot"
        assert set(b["batch"]) == {"sent_at", "priority", "unrouted"}
    assert collector.batches[0]["batch"]["unrouted"] == 1 and collector.batches[-1]["batch"]["unrouted"] == 3
    assert not list(Path(env["MEMVOY_SPILL_DIR"]).glob("*.spill"))
    assert NOBODY not in str(collector.batches)


def test_the_reporter_sends_normal_batches_once_its_own_agent_is_captured(env, collector):
    two_files(env, collector.url)
    _config.load()
    send()  # unrouted: support-bot's producer starts as the reporter
    collector.wait_for(lambda bs: len(bs) >= 1)
    send("support-bot")
    memvoy.shutdown(5.0)
    last = collector.batches[-1]
    BATCH.validate(envelope(last))
    assert last["batch"]["highest_seq_assigned"] == 1 and last["close"] == {"final_seq": 1}
    assert last["batch"]["unrouted"] == 1
    kinds = [e["kind"] for b in collector.batches for e in b["events"]]
    assert kinds == ["run.start", "memory.read"]


def test_a_collector_older_than_count_only_batches_keeps_the_count_local(env, collector, caplog):
    two_files(env, collector.url)
    _config.load()
    collector.refuse = lambda batch: (400, {}, b'{"error":"schema_invalid"}')
    send()
    collector.wait_for(lambda bs: len(bs) >= 1)
    send()
    memvoy.shutdown(5.0)
    assert len(collector.batches) == 2  # at once and at exit: not retried, spilled or held
    assert not list(Path(env["MEMVOY_SPILL_DIR"]).glob("*.spill"))
    status = _producer.status()
    assert status["unrouted"] == 2 and status["agents"]["support-bot"]["held"] == 0
    assert sum("does not take the count" in r.getMessage() for r in caplog.records) == 1


def test_a_busy_collector_does_not_say_the_count_is_kept_local(env, collector, caplog):
    two_files(env, collector.url)
    _config.load()
    collector.refuse = lambda batch: (503, {"Retry-After": "0"}, b"")
    send()
    collector.wait_for(lambda bs: len(bs) >= 1)
    memvoy.shutdown(5.0)
    assert not list(Path(env["MEMVOY_SPILL_DIR"]).glob("*.spill"))  # a snapshot: the next one resends
    assert "does not take the count" not in caplog.text


def test_a_producer_with_nothing_assigned_and_nothing_unrouted_sends_no_heartbeat(
    collector, tmp_path, monkeypatch
):
    monkeypatch.setattr(_producer, "unrouted_total", 0)
    env = {"MEMVOY_ENDPOINT": collector.url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = str(tmp_path)
    p = _producer.Producer(_config.resolve(env, {"flush_ms": 10}), heartbeat_s=0.05)
    p.start()
    try:
        time.sleep(0.4)
        assert collector.batches == []  # a batch must not claim a seq it never assigned
        monkeypatch.setattr(_producer, "unrouted_total", 3)
        collector.wait_for(lambda bs: len(bs) >= 1)
        assert set(collector.batches[0]["batch"]) == {"sent_at", "priority", "unrouted"}
    finally:
        p.stop()


def test_every_sdk_batch_says_unrouted_and_connector_batches_never_do(collector, tmp_path):
    env = {"MEMVOY_ENDPOINT": collector.url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = str(tmp_path)
    s = _config.resolve(env, {"flush_ms": 10})
    for kind in ("sdk", "connector"):
        p = _producer.Producer(s, kind=kind)
        p.start()
        try:
            p.capture({"kind": "run.start", "ts": "2026-12-12T15:02:11.204113Z", "agent": "a",
                       "run": {"ref": "r", "link_source": "explicit"}, "framework": "none"})  # fmt: skip
            assert p.flush(5.0)
        finally:
            p.stop()
    sdk, connector = collector.batches[0], collector.batches[-1]
    assert sdk["producer"]["kind"] == "sdk" and sdk["batch"]["unrouted"] == 0  # 0 is said, not left out
    assert connector["producer"]["kind"] == "connector" and "unrouted" not in connector["batch"]


def test_configure_agent_routes_events_with_no_other_name(env):
    two_files(env)
    _config.load()
    memvoy.configure(agent="triage")
    current = _events.active()
    assert current is not None and current[0].agent == "triage"
    assert _config.current().disabled_reason == "agent_file_no_default"  # it routes; it is not a default


# ---- end to end ----------------------------------------------------------------------------------------


def test_each_agent_sends_with_its_own_token_name_and_hash_key(env, monkeypatch, collector, caplog):
    two_files(env, collector.url)
    monkeypatch.setenv("MEMVOY_AGENT", "support-bot")
    _config.load()
    with memvoy.agent("triage"):
        send()
    send("triage")
    send()
    with memvoy.agent(NOBODY):
        send()
    assert memvoy.flush(5.0)
    got = reads(collector)
    assert set(got) == {TOKEN, TOKEN2}
    for token, agent, key in ((TOKEN, "support-bot", KEY), (TOKEN2, "triage", KEY2)):
        assert len(got[token]) == 2
        for producer_agent, e in got[token]:
            assert producer_agent == agent and e["agent"] == agent and "agent_source" not in e
            assert e["ref"]["h"] == Hasher(parse_hash_key(key)).native("mem-1")
    ids = {b["producer"]["id"] for b in collector.batches}
    assert len(ids) == 2 and len(_producer.producers()) == 2
    status = _producer.status()
    assert set(status["agents"]) == {"support-bot", "triage"} and status["agents"]["triage"]["queued"] == 0
    assert status["unrouted"] == 0
    assert "differs from the agent file" in caplog.text and NOBODY not in caplog.text
    assert TOKEN not in caplog.text and TOKEN2 not in caplog.text


def test_run_end_comes_from_every_producer_that_saw_the_run(env, monkeypatch, collector):
    two_files(env, collector.url)
    monkeypatch.setenv("MEMVOY_AGENT", "support-bot")
    _config.load()
    with memvoy.run("run-7"):
        send()
        send("triage")
    assert memvoy.flush(5.0)
    ends = {
        h["Authorization"]: [e["agent"] for e in b["events"] if e["kind"] == "run.end"]
        for b, h in zip(collector.batches, collector.headers, strict=True)
        if any(e["kind"] == "run.end" for e in b["events"])
    }
    assert ends == {"Bearer " + TOKEN: ["support-bot"], "Bearer " + TOKEN2: ["triage"]}


def test_shutdown_closes_every_producer_within_one_budget(env, monkeypatch, collector):
    two_files(env, collector.url)
    monkeypatch.setenv("MEMVOY_AGENT", "support-bot")
    monkeypatch.setenv("MEMVOY_FLUSH_MS", "60000")  # queued until shutdown
    _config.load()
    send()
    send("triage")
    collector.body_delays = [1.0, 1.0]  # each producer's last batch takes 1 s: side by side, not in turn
    started = time.monotonic()
    memvoy.shutdown(3.0)
    assert time.monotonic() - started < 1.8
    closed = {
        h["Authorization"] for b, h in zip(collector.batches, collector.headers, strict=True) if "close" in b
    }
    assert closed == {"Bearer " + TOKEN, "Bearer " + TOKEN2}


# ---- spill files -----------------------------------------------------------------------------------


def test_an_orphan_scan_keeps_a_sibling_agents_old_spill_file(tmp_path):
    other = _spill.destination(TOKEN2)
    f = _spill.SpillFile.create(str(tmp_path), {"id": new_ulid()}, other)
    path = Path(f.path)
    f.close(unlink=False)
    old = time.time() - _spill.FOREIGN_TTL_S - 60
    os.utime(path, (old, old))
    mine = _spill.destination(TOKEN)
    assert _spill.find_orphan(str(tmp_path), None, mine, keep=frozenset({other})) is None
    assert path.exists()
    assert _spill.find_orphan(str(tmp_path), None, mine) is None
    assert not path.exists()  # not a sibling: another token, unused for 24 h


# ---- fork ----------------------------------------------------------------------------------------------


def test_a_forked_child_drops_every_producer(env, collector, tmp_path):
    two_files(env, collector.url)
    body = textwrap.dedent(
        """
        import os, sys
        import memvoy
        from memvoy import _config, _events, _producer
        from memvoy._ulid import new_ulid

        def send(agent, ref):
            settings, hasher = _events.active(agent)
            event = {"kind": "memory.read", "op_id": new_ulid(), "ref": _events.native(hasher, ref)}
            _events.emit(settings, event, call_agent=agent)

        send("support-bot", "parent")
        send("triage", "parent")
        parents = {p.id for p in _producer.producers()}
        if os.fork() == 0:
            assert _producer.producers() == []
            send("triage", "child")
            assert len(_producer.producers()) == 1 and _producer.current().id not in parents
            memvoy.flush(5.0)
            sys.exit(0)
        _, status = os.wait()
        assert status == 0, status
        assert memvoy.flush(5.0)
        """
    )
    full = {**os.environ, **env, "MEMVOY_AGENT": "support-bot", "MEMVOY_FLUSH_MS": "60000"}
    proc = subprocess.run([sys.executable, "-c", body], env=full, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    got = reads(collector)
    assert sorted(e["agent"] for _, e in got[TOKEN]) == ["support-bot"]
    assert len(got[TOKEN2]) == 2
    producers_of_triage = {
        b["producer"]["id"]
        for b, h in zip(collector.batches, collector.headers, strict=True)
        if h["Authorization"] == "Bearer " + TOKEN2 and b["events"]
    }
    assert len(producers_of_triage) == 2  # the parent's and the child's own
