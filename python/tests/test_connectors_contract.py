"""Connector contract, builders, emitter and test kit (issue #56, design 5.10, 10.1, 10.2)."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from test_sdk_mem0 import HASHER, KEY
from test_sdk_sender import Collector

import memvoy_connectors
from memvoy import _events
from memvoy_connectors import Builder, Emitter, Record, ScopeInfo, utc_ts
from memvoy_connectors.testkit import CANARY, ConnectorContract, FakeConnector, FakeHarness, Harness

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas" / "v1"
_DOCS = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(SCHEMAS.rglob("*.json"))]
_REG = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in _DOCS)


def schema(name: str) -> Draft202012Validator:
    path = (
        SCHEMAS / f"{name}.json"
        if name in ("connector-manifest", "batch")
        else SCHEMAS / "events" / f"{name}.json"
    )
    return Draft202012Validator(json.loads(path.read_text("utf-8")), registry=_REG)


def check(event: Mapping[str, object], name: str) -> None:
    schema(name).validate(dict(event, seq=7) if name not in ("connector-manifest", "batch") else dict(event))


class TestFakeConnector(ConnectorContract):
    def make_harness(self) -> Harness:
        return FakeHarness(HASHER)

    def validate(self, event: Mapping[str, object], schema: str) -> None:
        check(event, schema)


def builder(kind: str = "mem0") -> Builder:
    return Builder(HASHER, kind, f"pgvector:{HASHER.host_exact('db:5432/app')}:{HASHER.native('memories')}")


RECORD = Record(
    "7b1c0e4e-3c55-4b8e-9d3c-2f8a6d4c1e90",
    f"First sentence of the memory. {CANARY}",
    None,
    "2026-12-12T07:02:13.540000-08:00",
    "jane@example.invalid",
    {"user_id": "engineering", "bad key!": "x", "agent_id": ""},
)


def test_version_observed_hashes_like_the_sdk_and_validates():
    obs = builder().version_observed(RECORD, observation="poll", precision="coarse", history="partial")
    check(obs.event, "version.observed")
    e = obs.event
    assert e["native_id"] == _events.native(HASHER, RECORD.native_id)  # the SDK's memory.write form
    assert e["content_hash"] == HASHER.content(RECORD.text) and e["fps"] == HASHER.fingerprints(RECORD.text)
    assert e["scope"] == _events.scope(HASHER, {"user_id": "engineering"})  # invalid key and value left out
    assert e["store_ts"] == "2026-12-12T15:02:13.540000Z"
    assert e["store_author"] == HASHER.native("jane@example.invalid")  # personal author: hash only
    assert (obs.id_hash, obs.native_value) == (e["native_id"]["h"], RECORD.native_id)  # type: ignore[index]
    wire = json.dumps(e)
    assert CANARY not in wire and "jane@" not in wire and CANARY not in repr(RECORD) + repr(obs)


def test_non_personal_author_is_a_native_pair_and_bad_refs_are_dropped():
    rec = Record("r-1", "Short.", "has space", "not a time", "strategy-1", {})
    e = (
        builder("agentcore")
        .version_observed(rec, observation="snapshot", precision="exact", history="none")
        .event
    )
    check(e, "version.observed")
    assert e["store_author"] == _events.native(HASHER, "strategy-1")
    assert e["native_version_ref"] is None and e["store_ts"] is None and "fps" not in e and "scope" not in e


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-12T15:02:13Z", "2026-12-12T15:02:13.000000Z"),
        ("2026-12-12T15:02:13.5+01:00", "2026-12-12T14:02:13.500000Z"),
        ("2026-12-12T15:02:13.123456", "2026-12-12T15:02:13.123456Z"),
        ("yesterday", None),
        (1734000000, None),
        ("", None),
    ],
)
def test_utc_ts(value, expected):
    assert utc_ts(value) == expected


def test_other_builders_validate():
    b = builder()
    absent = b.record_absent("7b1c", observation="reconcile", scope={"user_id": "engineering"}, store_ts=None)
    check(absent.event, "record.absent")
    assert absent.id_hash == HASHER.native("7b1c")
    check(b.store_observed(ScopeInfo({"user_id": "engineering"}, 12)).event, "store.observed")
    check(b.store_observed(manifest=FakeHarness(HASHER).connector().manifest()).event, "store.observed")
    times = {"started_at": "2026-12-12T15:00:00.000000Z", "ended_at": "2026-12-12T15:01:00.000000Z"}
    check(b.reconcile_done(**times, seen=10, absent=1).event, "reconcile.done")
    failed = b.reconcile_done(**times, seen=3, absent=0, error=RuntimeError(CANARY)).event
    check(failed, "reconcile.done")
    assert failed["error_class"] == "RuntimeError" and CANARY not in json.dumps(failed)
    gap = b.gap("checkpoint_lost", time_from=times["started_at"], time_to=times["ended_at"]).event
    check(gap, "gap")
    check(b.gap("poll_window", count_exact=4).event, "gap")
    pst = timezone(timedelta(hours=-8))
    lost = b.gap(
        "checkpoint_lost", time_from=datetime(2026, 12, 12, 7, 0, tzinfo=pst), time_to=datetime(2026, 12, 13)
    )
    check(lost.event, "gap")
    assert (lost.event["time_from"], lost.event["time_to"]) == (
        "2026-12-12T15:00:00.000000Z",
        "2026-12-13T00:00:00.000000Z",
    )
    with pytest.raises(ValueError):
        b.gap("checkpoint_lost", time_from="last tuesday")


@pytest.mark.parametrize(
    "call",
    [
        lambda b: b.record_absent("", observation="poll"),
        lambda b: b.record_absent("x" * 1025, observation="poll"),
        lambda b: b.record_absent("ok", observation="bogus"),
        lambda b: b.gap("seq_hole"),
        lambda b: b.version_observed(RECORD, observation="poll", precision="exact", history="most"),
    ],
)
def test_unbuildable_input_raises_without_the_value(call):
    with pytest.raises(ValueError) as info:
        call(builder())
    assert CANARY not in str(info.value) and "xxxx" not in str(info.value)


def test_builder_rejects_unknown_store_kind_and_bad_ref():
    with pytest.raises(ValueError):
        Builder(HASHER, "redis", "x:y:z")
    with pytest.raises(ValueError):
        Builder(HASHER, "mem0", "has space")


def test_registry_loads_by_name_and_refuses_a_second_class_under_one_name():
    assert memvoy_connectors.load("fake") is FakeConnector
    assert memvoy_connectors.register(FakeConnector) is FakeConnector  # idempotent
    with pytest.raises(ValueError):
        memvoy_connectors.register(type("Other", (FakeConnector,), {}))
    with pytest.raises(KeyError):
        memvoy_connectors.load("nope")


def test_emitter_is_its_own_connector_producer(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMVOY_DISABLED", "1")  # the host may switch the global SDK off; emitters ignore env
    collector = Collector()
    try:
        emitters = [
            Emitter(endpoint=collector.url, token=f"tok-{i}", hmac_key=KEY, spill_dir=str(tmp_path / str(i)))
            for i in range(2)
        ]
        b = builder()
        for em in emitters:
            em.capture(
                b.version_observed(RECORD, observation="snapshot", precision="coarse", history="partial")
            )
            em.capture(b.gap("poll_window", count_exact=1).event)
            assert em.flush(5.0)
        validator = schema("batch")
        for batch in collector.batches:
            batch.pop("_status")
            validator.validate(batch)
            producer = batch["producer"]
            assert producer["kind"] == "connector" and "agent" not in producer
            assert producer["sdk"] == f"memvoy-connectors/{memvoy_connectors.__version__}"
            assert [e["seq"] for e in batch["events"]] == [0, 1]  # own seq per instance
        assert {b["producer"]["id"] for b in collector.batches} == {em.producer_id for em in emitters}
        assert {h["Authorization"] for h in collector.headers} == {"Bearer tok-0", "Bearer tok-1"}
        assert CANARY not in json.dumps(collector.batches)
        for em in emitters:
            em.shutdown(1.0)
    finally:
        collector.server.shutdown()


def test_emitter_refuses_unusable_settings_without_echoing_them(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(ValueError, match="malformed_hmac_key") as info:
        Emitter(endpoint="https://c.test", token="secret-tok", hmac_key="mvk1.nope", spill_dir=str(tmp_path))
    assert "secret-tok" not in str(info.value) + caplog.text and "mvk1.nope" not in caplog.text
