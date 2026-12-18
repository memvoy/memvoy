"""Connector contract, builders, emitter and test kit (issue #56, design 5.10, 10.1, 10.2)."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource
from test_sdk_mem0 import HASHER, KEY
from test_sdk_sender import Collector

import memvoy_connectors
from memvoy import _events
from memvoy_connectors import Builder, Emitter, Record, ScopeInfo, utc_ts
from memvoy_connectors.emitter import STORE_KINDS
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


T0 = "2026-12-12T15:00:00.000000Z"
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
    assert CANARY not in wire and "jane@" not in wire
    reprs = repr(RECORD) + repr(obs) + repr(ScopeInfo({"user_id": "engineering"}, 3))
    for value in (CANARY, "jane@", "engineering", RECORD.native_id, "07:02"):
        assert value not in reprs


def test_a_git_author_email_is_case_folded_before_hashing_and_a_mem0_author_is_not():
    rec = Record("CLAUDE.md#a", "Short.", None, None, "ÉLODIE.Straße@Exämple.org", {})
    git = builder("git").version_observed(rec, observation="poll", precision="exact", history="full")
    assert git.event["store_author"] == HASHER.native("élodie.strasse@exämple.org")  # the keys vector
    mem0 = builder().version_observed(rec, observation="poll", precision="exact", history="full")
    assert mem0.event["store_author"] == HASHER.native("ÉLODIE.Straße@Exämple.org")  # attributed_to: exact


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
        ("2026-12-12 15:02:13", "2026-12-12T15:02:13.000000Z"),
        ("2026-12-12T15:02:13+0000", None),  # 3.11+ fromisoformat takes these; one form on every version
        ("20261212T150213Z", None),
        ("2026-12-12T15:02:13.1234567Z", None),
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


def test_mem0_connectors_declare_side_copies(tmp_path):
    """The deletion receipt's fallback: every Mem0 side copy is declared and none is checked yet (pgvector's
    flip when the verify job runs the read-only probes, PP4; hosted Mem0 has no API for them), so a receipt
    names each one as not verified. No I/O: the manifest is built from config alone."""
    pg_cls, hosted_cls = memvoy_connectors.load("mem0_pgvector"), memvoy_connectors.load("mem0_platform")
    pg = pg_cls({"host": "db.invalid"}, {}, HASHER)
    hosted = hosted_cls({"project_id": "proj-test-only"}, {}, HASHER)
    for c in (pg, hosted):
        manifest = c.manifest()
        check(manifest, "connector-manifest")
        check(builder().store_observed(manifest=manifest).event, "store.observed")
        copies = manifest["side_copies"]
        assert [s["name"] for s in copies] == ["entities", "history", "messages"]  # type: ignore[union-attr]
        assert not any(s["checked"] for s in copies)  # type: ignore[union-attr]

    def readable(c: object) -> dict[str, bool]:
        return {s.name: s.readable for s in c.side_copies()}  # type: ignore[attr-defined]

    assert readable(hosted) == {"entities": False, "history": True, "messages": False}
    git = memvoy_connectors.load("git")({"url": "https://example.invalid/r.git"}, {}, HASHER)
    for c in (pg, hosted, git):  # memvoy#123: a connector asks for no write access
        manifest = c.manifest()
        assert not {"restore", "erase"} & set(manifest["capabilities"])  # type: ignore[arg-type]
        assert "write" not in manifest.get("credentials", {})  # type: ignore[operator]
    assert hosted.manifest()["capabilities"]["credential_can_write"] is True  # type: ignore[index]
    assert "credential_can_write" not in pg.manifest()["capabilities"]  # type: ignore[operator]  # not connected
    assert readable(pg) == {"entities": True, "history": False, "messages": False}  # no history file
    history = tmp_path / "history.db"
    history.write_bytes(b"")
    with_history = pg_cls({"host": "db.invalid", "history_db_path": str(history)}, {}, HASHER)
    assert readable(with_history) == {"entities": True, "history": True, "messages": True}


def test_manifest_leaves_side_copies_out_when_undeclared_and_rejects_bad_ones():
    manifest = FakeHarness(HASHER).connector().manifest()
    assert "side_copies" not in manifest
    check(dict(manifest, side_copies=[]), "connector-manifest")  # declared: the store keeps none
    for bad in (
        [{"name": "Entity Table", "readable": False, "checked": False}],
        [{"name": "history", "readable": True}],
        [{"name": "history", "readable": True, "checked": False, "rows": 3}],
    ):
        with pytest.raises(ValidationError):
            check(dict(manifest, side_copies=bad), "connector-manifest")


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


@pytest.mark.parametrize(
    "call",
    [
        lambda b: b.reconcile_done(started_at=T0, ended_at=T0, seen=-1, absent=0),
        lambda b: b.reconcile_done(started_at=T0, ended_at=T0, seen=1, absent=True),
        lambda b: b.reconcile_done(started_at="soon", ended_at=T0, seen=1, absent=0),
        lambda b: b.gap("poll_window", count_exact=1.5),
        lambda b: b.gap("poll_window", count_max=2**53),
        lambda b: b.version_observed(
            RECORD,
            observation="poll",
            precision="exact",
            history="none",
            run={"ref": "a b", "link_source": "explicit"},
        ),
        lambda b: b.version_observed(
            RECORD,
            observation="poll",
            precision="exact",
            history="none",
            run={"ref": "r1", "link_source": "guess"},
        ),
        lambda b: b.version_observed(
            RECORD,
            observation="poll",
            precision="exact",
            history="none",
            run={"ref": "r1", "link_source": "explicit", "x": "y"},
        ),
    ],
)
def test_pass_through_values_are_checked_before_they_can_cost_a_batch(call):
    with pytest.raises(ValueError):
        call(builder())


def test_supersedes_is_a_native_pair_and_checked():
    b = builder("git")
    o = b.version_observed(
        Record("CLAUDE.md#new", "# New\nbody"), observation="poll", precision="exact", history="full",
        supersedes="CLAUDE.md#old",
    )  # fmt: skip
    check(o.event, "version.observed")
    assert o.event["supersedes"] == {"v": "CLAUDE.md#old", "h": b.hasher.native("CLAUDE.md#old")}
    with pytest.raises(ValueError):
        b.version_observed(
            Record("a", "t"), observation="poll", precision="exact", history="full", supersedes=""
        )
    check(b.gap("history_rewritten").event, "gap")


def test_valid_run_is_sent_and_a_bad_estimate_is_left_out():
    b = builder()
    run = {"ref": "01JF3Q9X0M6V0KQ3T4F6Y8Z2AB", "link_source": "explicit"}
    e = b.version_observed(RECORD, observation="poll", precision="exact", history="none", run=run).event
    check(e, "version.observed")
    assert e["run"] == run
    for est in (True, -1, 1.5, 2**53):
        assert "est_count" not in b.store_observed(ScopeInfo({"user_id": "x"}, est)).event  # type: ignore[arg-type]


def test_builder_rejects_unknown_store_kind_and_bad_ref():
    with pytest.raises(ValueError):
        Builder(HASHER, "redis", "x:y:z")
    with pytest.raises(ValueError):
        Builder(HASHER, "mem0", "has space")


def test_store_kinds_match_the_schema_and_side_copies_name_their_main_store():
    for v in ("v1", "v2"):
        defs = json.loads((ROOT / "schemas" / v / "defs.json").read_text("utf-8"))
        assert STORE_KINDS == frozenset(defs["$defs"]["store_kind"]["enum"])
    main = f"pgvector:{HASHER.host_exact('db:5432/app')}:{HASHER.native('memories')}"
    side = "mem0_entities:" + main.split(":", 1)[1]
    b = Builder(HASHER, "mem0_entities", side, side_of=main)
    assert b.store == {"kind": "mem0_entities", "ref": side, "side_of": main}
    for kind, side_of in (("mem0_entities", None), ("mem0", main), ("mem0_history", "has space")):
        with pytest.raises(ValueError):
            Builder(HASHER, kind, side, side_of=side_of)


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
            assert batch["events"][1]["producer_ulid"] == producer["id"]  # the collector requires it on gaps
        assert {b["producer"]["id"] for b in collector.batches} == {em.producer_id for em in emitters}
        assert {h["Authorization"] for h in collector.headers} == {"Bearer tok-0", "Bearer tok-1"}
        assert {h["User-Agent"] for h in collector.headers} == {
            f"memvoy-connectors/{memvoy_connectors.__version__}"
        }
        assert CANARY not in json.dumps(collector.batches)
        for em in emitters:
            em.shutdown(1.0)
    finally:
        collector.server.shutdown()


def emitter(collector: Collector, tmp_path: Path, **kw: object) -> Emitter:
    em = Emitter(endpoint=collector.url, token="tok", hmac_key=KEY, spill_dir=str(tmp_path), **kw)  # type: ignore[arg-type]
    em._producer._flush_s = 0.01
    return em


REJECTED = (400, {}, b'{"error": "kind_not_allowed"}')


def test_flush_is_false_while_the_collector_refuses_a_batch_and_nothing_is_dropped(tmp_path):
    collector = Collector()
    collector.script = [REJECTED] * 1000
    try:
        em = emitter(collector, tmp_path)
        em._producer._backoff_base_s = 0.01
        em.capture(builder().gap("poll_window", count_exact=1))
        assert em.flush(0.5) is False  # the host must not commit its cursor
        assert em.status()["dropped"] == 0 and em.status()["last_reject"] == "kind_not_allowed"
        collector.script.clear()  # fixed (an upgraded collector, a corrected token)
        em.capture(builder().gap("poll_window", count_exact=2))
        assert em.flush(5.0) is True  # kept and retried: both arrive
        counts = sorted(
            e["count_exact"] for b in collector.batches if b["_status"] == 202 for e in b["events"]
        )
        assert counts == [1, 2] and em.status()["dropped"] == 0
        em.shutdown(1.0)
    finally:
        collector.server.shutdown()


COLLECTOR_400_CODES = [  # memvoy-platform go/internal/collector and tokens.Classify (kept and retried)
    "agent_not_allowed",
    "invalid_body",
    "invalid_json",
    "kind_not_allowed",
    "producer_kind_mismatch",
    "producer_token_mismatch",
    "schema_invalid",
    "unsupported_encoding",
]


@pytest.mark.parametrize("code", COLLECTOR_400_CODES)
def test_last_reject_reports_each_collector_code(tmp_path, code):
    collector = Collector()
    collector.script = [(400, {}, b'{"error": "%s"}' % code.encode())] * 100
    try:
        em = emitter(collector, tmp_path)
        em.capture(builder().gap("poll_window", count_exact=1))
        assert em.flush(0.5) is False and em.status()["last_reject"] == code
        em.shutdown(1.0)
    finally:
        collector.server.shutdown()


@pytest.mark.parametrize("body", [b'{"error": "rate_limited_new"}', b'{"error": "Kind X Refused"}', b"{}"])
def test_last_reject_is_one_of_the_collector_codes(tmp_path, body):
    collector = Collector()
    collector.script = [(400, {}, body)] * 100
    try:
        em = emitter(collector, tmp_path)
        em.capture(builder().gap("poll_window", count_exact=1))
        assert em.flush(0.5) is False
        assert em.status()["last_reject"] == "unknown"
        em.shutdown(1.0)
    finally:
        collector.server.shutdown()


def test_capture_waits_for_room_instead_of_dropping(tmp_path):
    collector = Collector()
    collector.body_delays = [0.05] * 20
    try:
        em = emitter(collector, tmp_path)
        em._producer._capacity = 2
        for i in range(8):
            em.capture(builder().gap("poll_window", count_exact=i))
        assert em.flush(10.0) is True
        assert em.status()["dropped"] == 0 and collector.accepted_seqs() == list(range(8))
        em.shutdown(1.0)
        full = emitter(collector, tmp_path / "b", capture_wait_s=0.0)
        full._producer._capacity = 1
        full._producer._flush_s = 5.0  # nothing leaves the queue during the test
        full.capture(builder().gap("poll_window", count_exact=1))
        full.capture(builder().gap("poll_window", count_exact=2))
        assert full.flush(5.0) is False  # one event was dropped after the (zero) wait
        full.shutdown(1.0)
    finally:
        collector.server.shutdown()


def test_producer_refuses_an_unknown_kind_or_sdk_label(tmp_path):
    from memvoy import _config, _producer

    settings = _config.resolve({}, {"endpoint": "https://c.test", "token": "t", "hmac_key": KEY})
    for kw in ({"kind": "server"}, {"sdk": "no version"}):
        with pytest.raises(ValueError):
            _producer.Producer(settings, **kw)  # type: ignore[arg-type]


def test_emitter_refuses_unusable_settings_without_echoing_them(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(ValueError, match="malformed_hmac_key") as info:
        Emitter(endpoint="https://c.test", token="secret-tok", hmac_key="mvk1.nope", spill_dir=str(tmp_path))
    assert "secret-tok" not in str(info.value) + caplog.text and "mvk1.nope" not in caplog.text


def test_pause_is_one_object():
    """reconcile's pause point is compared with `is`: copies and pickles stay the same object."""
    import copy
    import pickle

    from memvoy_connectors import PAUSE, Pause

    assert Pause() is PAUSE and copy.copy(PAUSE) is PAUSE and copy.deepcopy(PAUSE) is PAUSE
    assert pickle.loads(pickle.dumps(PAUSE)) is PAUSE and repr(PAUSE) == "PAUSE"


def test_reconcile_yields_only_observations_or_pause():
    """The testkit check: a None (a builder or helper that returned nothing) is a contract error,
    never skipped as a pause."""
    from memvoy_connectors import PAUSE
    from memvoy_connectors.testkit import reconcile_observations

    absent = builder().record_absent("7b1c", observation="reconcile")

    class Yields:
        def __init__(self, *items: object) -> None:
            self.items = items

        def reconcile(self, known: Mapping[str, str]) -> object:
            return iter(self.items)

    assert reconcile_observations(Yields(PAUSE, absent, PAUSE), {}) == [absent]  # type: ignore[arg-type]
    with pytest.raises(AssertionError, match="NoneType"):
        reconcile_observations(Yields(absent, None), {})  # type: ignore[arg-type]


def test_the_emitter_refuses_pause(tmp_path):
    from memvoy_connectors import PAUSE

    collector = Collector()
    try:
        em = emitter(collector, tmp_path)
        with pytest.raises(TypeError, match="pause point"):
            em.capture(PAUSE)  # type: ignore[arg-type]
        em.shutdown(1.0)
    finally:
        collector.server.shutdown()
