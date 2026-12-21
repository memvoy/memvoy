"""Hosted Mem0 (Mem0 Platform) connector, task d4c95aa8 P3: contract test kit and window reads against
the fake Mem0 Platform API."""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from typing import Any

import pytest
from test_connectors_contract import check
from test_sdk_mem0 import HASHER

import memvoy_connectors
from memvoy import _storeref
from memvoy_connectors import PAUSE, Observation
from memvoy_connectors.mem0_platform import Mem0PlatformConnector, UnstableListing
from memvoy_connectors.mem0_platform_api import PlatformError, ProjectMismatch, WriteRefused
from memvoy_connectors.testkit import CANARY, ConnectorContract, Harness, drain
from memvoy_connectors.testkit.mem0_platform_fake import FakePlatform


class PlatformHarness(Harness):
    hasher = HASHER
    scopes = [{"user_id": "alice"}, {"agent_id": "planner"}]
    read_only_errors = (WriteRefused,)

    def __init__(self, fake: FakePlatform | None = None, **config: Any) -> None:
        self.fake = fake or FakePlatform()
        self._serving = self.fake.serve()
        self._serving.__enter__()
        self.config = {
            "project_id": self.fake.project_id,
            "host": self.fake.url,
            "poll_lag_s": 0,
            "requests_per_s": 100,
            **config,
        }

    def connector(self, throttle=None) -> Mem0PlatformConnector:
        return Mem0PlatformConnector(self.config, {"api_key": self.fake.api_key}, HASHER, throttle)

    def write(self, text: str, scope: Mapping[str, str]) -> str:
        return self.fake.add(text, **scope)

    def update(self, native_id: str, text: str) -> None:
        self.fake.update(native_id, text)

    def delete(self, native_id: str) -> None:
        self.fake.delete(native_id)

    def write_with_read_credentials(self) -> None:
        c = self.connector()
        c._api()._request("POST", "/v3/memories/add/", payload={"messages": []})

    def settle(self) -> None:
        time.sleep(0.002)

    def close(self) -> None:
        self._serving.__exit__(None, None, None)


class TestMem0PlatformContract(ConnectorContract):
    def make_harness(self) -> Harness:
        return PlatformHarness()

    def validate(self, event: Mapping[str, object], schema: str) -> None:
        check(event, schema)


@pytest.fixture
def harness():
    h = PlatformHarness()
    yield h
    h.close()


def test_registered_and_store_ref_is_the_sdk_form(harness):
    assert memvoy_connectors.load("mem0_platform") is Mem0PlatformConnector
    c = harness.connector()
    sdk = _storeref.store_ref("mem0_platform", {"host": harness.fake.url, "project_id": "proj_fake1"}, HASHER)
    assert c.builder.store == {"kind": "mem0", "ref": sdk}
    with pytest.raises(ValueError):
        Mem0PlatformConnector({"host": harness.fake.url}, {"api_key": "k"}, HASHER)


def test_scope_keys_as_stored_run_id_from_session_id(harness):
    full = harness.write(CANARY, {"user_id": "u1", "agent_id": "a1", "app_id": "app1", "run_id": "r1"})
    bare = harness.write(CANARY, {"agent_id": "a1"})  # e.g. a plugin that dropped run_id and user_id
    seen = {o.native_value: o.event for o in harness.connector().snapshot_all()}
    assert set(seen[full]["scope"]) == {"user_id", "agent_id", "app_id", "run_id"}
    assert seen[full]["scope"]["run_id"]["v"] == "r1"
    assert set(seen[bare]["scope"]) == {"agent_id"}
    assert seen[full]["content_hash"] == HASHER.content(CANARY)
    assert {s.native["run_id"] for s in harness.connector().discover() if "run_id" in s.native} == {"r1"}


def test_project_mismatch_stops_before_any_read():
    h = PlatformHarness(project_id="proj_other")
    try:
        h.write(CANARY, {"user_id": "u1"})
        with pytest.raises(ProjectMismatch):
            list(h.connector().snapshot_all())
        assert [p for _, p in h.fake.requests] == ["/v1/ping/"]
    finally:
        h.close()


@pytest.mark.parametrize("shuffle", [False, True])
def test_large_project_is_read_in_one_page_windows(shuffle):
    """2,500 memories over ~7 h, listed in a different order on every request: every memory is read
    exactly once, each window is one request, and narrowing stays cheap."""
    fake = FakePlatform(shuffle=shuffle, realtime=False)
    ids = {fake.add(f"Memory {i}.", step=10.0, user_id=f"u{i % 7}") for i in range(2500)}
    h = PlatformHarness(fake)
    try:
        seen = [o.native_value for o in h.connector().snapshot_all()]
        assert sorted(seen) == sorted(ids)
        lists = sum(1 for m, p in fake.requests if p == "/v3/memories/")
        assert 2500 / 200 <= lists < 100  # windows of one page, plus narrowing probes
    finally:
        h.close()


def test_changes_backlog_is_paged_and_each_version_seen_once():
    """A 450-version backlog since the cursor (e.g. after downtime) comes in one-page windows, each
    version once, oldest first; the next poll finds nothing."""
    fake = FakePlatform(shuffle=True, realtime=False)
    h = PlatformHarness(fake)
    try:
        c = h.connector()
        cursor: str | None = "u:" + fake.tick(0) + "|"
        ids = [fake.add(f"Backlog {i}.", step=10.0, agent_id="a1") for i in range(450)]
        batches = 0
        seen: list[Observation] = []
        while True:
            batch = c.changes(cursor)
            seen += batch.observations
            cursor, batches = batch.next_cursor, batches + 1
            if not batch.more:
                break
        assert [o.native_value for o in seen] == ids
        assert batches >= 3 and {o.event["observation"] for o in seen} == {"poll"}
        assert drain(c, cursor)[0] == []
    finally:
        h.close()


def test_unstable_listing_raises_and_cursor_is_not_moved(harness):
    harness.write(CANARY, {"user_id": "u1"})
    c = harness.connector()
    cursor = c.start_cursor()
    harness.settle()
    harness.write(CANARY, {"user_id": "u1"})
    harness.settle()
    harness.fake.fail_next(200, {"count": 2, "next": None, "previous": None, "results": []}, times=2)
    c._api()  # ping first, so the scripted answers hit the list
    with pytest.raises(UnstableListing):
        c.changes(cursor)
    assert len(c.changes(cursor).observations) == 1


def test_changes_reads_a_crowded_instant_to_its_end(monkeypatch):
    """2,500 rows share one updated_at (a batch update), with a slow clock: the full read of that
    instant is never cut by the budget (a later call could not resume it), so polling moves past it
    instead of starting the read over on every call. (A full read needs a stable order within one
    read, hence no shuffle.)"""
    import memvoy_connectors.mem0_platform as mp

    clock = iter(range(10**6))
    monkeypatch.setattr(mp, "_monotonic", lambda: float(next(clock)))
    fake = FakePlatform(realtime=False)
    h = PlatformHarness(fake)
    try:
        c = h.connector()
        c._api()
        cursor: str | None = "u:" + fake.tick(0) + "|"
        fake.tick(5)
        crowded = {fake.add(f"Batch {i}.", step=0, agent_id="a1") for i in range(2500)}
        after = fake.add("After the batch.", step=5, agent_id="a1")
        seen: list[str] = []
        for _ in range(50):
            batch = c.changes(cursor)
            seen += [o.native_value for o in batch.observations]
            cursor = batch.next_cursor
            if not batch.more:
                break
        assert set(seen) == crowded | {after} and len(seen) == 2501 and seen[-1] == after
    finally:
        h.close()


def test_first_probe_guesses_the_width_from_its_count():
    """A walk's first window over a page is narrowed from the sample its page gives, not by halving
    15-20 times from 2023."""
    fake = FakePlatform(shuffle=True, realtime=False)
    for i in range(1000):
        fake.add(f"Memory {i}.", step=10.0, user_id="u1")
    h = PlatformHarness(fake)
    try:
        c = h.connector()
        c._api()
        before = len(fake.requests)
        assert len(list(c.snapshot_all())) == 1000
        assert len(fake.requests) - before <= 30  # 45 when halving from 2023
    finally:
        h.close()


def _reconcile(
    c: Mem0PlatformConnector, known: Mapping[str, str], cursor: str | None = None
) -> list[Observation]:
    out = []
    for item in c.reconcile(known, cursor):
        if item is not PAUSE:
            check(item.event, item.kind)
            out.append(item)
    return out


def test_reconcile_verifies_absences_and_counts_missed_rows(harness):
    a = harness.write("Reconcile A.", {"user_id": "u1"})
    b = harness.write("Reconcile B.", {"user_id": "u1"})
    c = harness.connector()
    known = {HASHER.native(a): a, HASHER.native(b): b}
    harness.delete(b)
    missed = harness.write("Never polled.", {"user_id": "u1"})
    harness.settle()
    out = _reconcile(c, known, c.start_cursor())
    kinds = [(o.kind, o.native_value) for o in out]
    assert ("record.absent", b) in kinds and ("version.observed", missed) in kinds
    assert ("version.observed", a) not in kinds
    gap = next(o for o in out if o.kind == "gap")
    assert gap.event["reason"] == "poll_window" and gap.event["count_exact"] == 1
    done = out[-1]
    assert done.kind == "reconcile.done" and done.event["status"] == "ok" and done.event["absent"] == 1
    assert ("GET", f"/v1/memories/{b}/") in harness.fake.requests  # the absence was confirmed


def test_reconcile_trusts_no_absence_the_api_cannot_confirm(harness):
    a = harness.write("Still here.", {"user_id": "u1"})
    c = harness.connector()
    c._api()
    harness.fake.fail_next(200, {"count": 0, "next": None, "previous": None, "results": []})
    out = []
    with pytest.raises(Exception) as err:
        for item in c.reconcile({HASHER.native(a): a}):
            if item is not PAUSE:
                out.append(item)
    assert type(err.value).__name__ == "ListingIncomplete"
    assert not [o for o in out if o.kind == "record.absent"]
    assert out[-1].kind == "reconcile.done" and out[-1].event["status"] == "error"


def test_reconcile_rechecks_the_project_before_trusting_not_found(harness):
    """The key is re-scoped to another project after the start-up check: the walk sees nothing of
    ours and every GET answers "not found". No record.absent, and the pass ends with an error."""
    ids = [harness.write(f"Kept {i}.", {"user_id": "u1"}) for i in range(5)]
    c = harness.connector()
    c._api()  # confirmed once, at start
    harness.fake.project_id, harness.fake.memories = "proj_other", {}  # what the key now reaches
    out = []
    with pytest.raises(ProjectMismatch):
        for item in c.reconcile({HASHER.native(i): i for i in ids}):
            if item is not PAUSE:
                out.append(item)
    assert not [o for o in out if o.kind == "record.absent"]
    assert out[-1].kind == "reconcile.done" and out[-1].event["status"] == "error"
    assert not [p for m, p in harness.fake.requests if p.startswith("/v1/memories/")]


def _requests_per_step(fake: FakePlatform, it) -> list[int]:
    """Requests made by each next() of `it` (after the first, which also pings)."""
    counts, before = [], len(fake.requests)
    for _ in it:
        counts.append(len(fake.requests) - before)
        before = len(fake.requests)
    return counts[1:]


def test_reconcile_makes_one_request_per_step():
    """Narrowing, paging and the absence checks each yield: no next() makes more than one request,
    so a pass with many deletions never runs into the host's call timeout. Absences are checked on
    a random sample of VERIFY_MAX, and the rest follow."""
    fake = FakePlatform(shuffle=True, realtime=False)
    ids = [fake.add(f"Memory {i}.", step=10.0, user_id=f"u{i % 3}") for i in range(700)]
    h = PlatformHarness(fake)
    try:
        for mid in ids[:60]:
            fake.delete(mid)
        c = h.connector()
        known = {HASHER.native(i): i for i in ids}
        counts = _requests_per_step(fake, c.reconcile(known))
        assert counts and max(counts) <= 1
        out = _reconcile(h.connector(), known)
        assert sorted(o.native_value for o in out if o.kind == "record.absent") == sorted(ids[:60])
        gets = [p for m, p in fake.requests if p.startswith("/v1/memories/")]
        assert len(gets) == 2 * 50  # VERIFY_MAX per pass
    finally:
        h.close()


def test_changes_stops_within_its_budget(monkeypatch):
    """A slow clock (1 s per step): one changes() call stops after CHANGES_BUDGET_S with more=True,
    and the next call continues from the narrowed width instead of starting over."""
    import memvoy_connectors.mem0_platform as mp

    clock = iter(range(10**6))
    monkeypatch.setattr(mp, "_monotonic", lambda: float(next(clock)))
    fake = FakePlatform(shuffle=True, realtime=False)
    h = PlatformHarness(fake)
    try:
        c = h.connector()
        c._api()
        cursor: str | None = "u:" + fake.tick(0) + "|"
        ids = [fake.add(f"Backlog {i}.", step=0.5, agent_id="a1") for i in range(2000)]
        seen: list[str] = []
        calls = cut = 0
        while True:
            before = len(fake.requests)
            batch = c.changes(cursor)
            assert len(fake.requests) - before <= mp.CHANGES_BUDGET_S + 1
            cut += batch.more and not batch.observations
            seen += [o.native_value for o in batch.observations]
            cursor, calls = batch.next_cursor, calls + 1
            if not batch.more:
                break
            assert calls < 200
        assert seen == ids and cut  # some calls stopped at the budget, and none started over
    finally:
        h.close()


# ---- P4: expiry, history, observe_ids -----------------------------------------------------------


def test_versions_carry_expires_at(harness):
    dated = harness.write("Expires later.", {"user_id": "u1"})
    plain = harness.write("Never expires.", {"user_id": "u1"})
    harness.fake.set_expiry(dated, "2099-12-31")
    seen = {o.native_value: o.event for o in harness.connector().snapshot_all()}
    for event in seen.values():
        check(event, "version.observed")
    assert seen[dated]["expires_at"] == "2099-12-30T10:00:00.000000Z"  # 00:00 at UTC+14
    assert seen[plain]["expires_at"] is None and seen[plain]["history"] == "full"


def test_expires_at_left_out_when_the_store_does_not_say():
    from memvoy_connectors.mem0_platform import _expiry

    assert _expiry({}) is memvoy_connectors.UNKNOWN
    assert _expiry({"expiration_date": "31/12/2099"}) is memvoy_connectors.UNKNOWN
    assert _expiry({"expiration_date": "2099-12-31T08:00:00+02:00"}) == "2099-12-31T06:00:00.000000Z"
    record = memvoy_connectors.Record("m1", CANARY, expires_at=memvoy_connectors.UNKNOWN)
    event = (
        memvoy_connectors.Builder(HASHER, "mem0", "x:k1:" + "A" * 43 + ":k1:" + "A" * 43)
        .version_observed(record, observation="poll", precision="coarse", history="full")
        .event
    )
    assert "expires_at" not in event


def test_reconcile_reports_an_expiry_not_a_bare_delete(harness):
    gone = harness.write("Expired.", {"user_id": "u1"})
    kept = harness.write("Kept.", {"user_id": "u1"})
    harness.fake.set_expiry(gone, "2020-01-01")
    out = _reconcile(harness.connector(), {HASHER.native(gone): gone, HASHER.native(kept): kept})
    mine = [(o.kind, o.event.get("expires_at")) for o in out if o.native_value == gone]
    assert mine == [("version.observed", "2019-12-31T10:00:00.000000Z"), ("record.absent", None)]
    assert out[-1].event["status"] == "ok" and out[-1].event["absent"] == 1


def test_reconcile_leaves_a_date_only_expiry_undecided_until_it_surely_passed(harness):
    """expiration_date = today: Mem0 may still serve it, so a row the listing missed is neither
    absent nor proof of an incomplete listing. Two days later it is surely expired: absent."""
    from datetime import datetime, timedelta, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    mid = harness.write("Ends today.", {"user_id": "u1"})
    harness.fake.set_expiry(mid, today)
    harness.fake.unlisted.add(mid)
    known = {HASHER.native(mid): mid}
    out = _reconcile(harness.connector(), known)
    assert [o.kind for o in out if o.native_value == mid] == ["version.observed"]
    assert out[-1].event["status"] == "ok" and out[-1].event["absent"] == 0
    later = harness.connector()
    later._now = lambda: datetime.now(timezone.utc) + timedelta(days=2)  # type: ignore[method-assign]
    out = _reconcile(later, known)
    assert [o.kind for o in out if o.native_value == mid] == ["version.observed", "record.absent"]
    assert out[-1].event["status"] == "ok" and out[-1].event["absent"] == 1


def test_get_version_reads_the_history_route(harness):
    mid = harness.write("First version.", {"user_id": "u1", "run_id": "r9"})
    harness.update(mid, "Second version.")
    harness.delete(mid)
    rows = harness.fake.histories[mid]
    c = harness.connector()
    first = c.get_version(mid, rows[0]["id"])
    assert first is not None and first.text == "First version." and first.native_version_ref == rows[0]["id"]
    assert first.scope == {"user_id": "u1", "run_id": "r9"}
    assert c.get_version(mid, rows[1]["id"]).text == "Second version."
    assert c.get_version(mid, rows[2]["id"]) is None  # the DELETE row
    assert c.get_version(mid, "no-such-row") is None


def test_find_version_matches_history_text(harness):
    """Plan export without a version ref (task 54ea11b3): the newest history text `match` accepts, in
    one history call; a deleted memory's last text is still found (the fake keeps history)."""
    mid = harness.write("First version.", {"user_id": "u1", "run_id": "r9"})
    harness.update(mid, "Second version.")
    harness.delete(mid)
    c = harness.connector()
    seen: list[str] = []

    def is_first(text: str) -> bool:
        seen.append(text)
        return text == "First version."

    got = c.find_version(mid, is_first)
    assert got is not None and got.text == "First version." and got.native_version_ref is None
    assert got.scope == {"user_id": "u1", "run_id": "r9"}
    assert c.find_version(mid, lambda t: t == "Second version.").text == "Second version."  # the last text
    assert c.find_version(mid, lambda t: False) is None
    assert c.find_version("no-such-memory", lambda t: True) is None
    assert "Second version." in seen  # every candidate is offered to match, never compared here
    # Hosted history after a delete is unverified (the Mem0 Platform Worker): a DELETE row shaped as
    # in OSS Mem0 (new_memory None, the last text in old_memory) still gives the last text.
    rows = harness.fake.histories[mid]
    rows[-1]["new_memory"] = None
    del rows[1]  # the UPDATE row gone too: only the DELETE row's old_memory holds it
    assert c.find_version(mid, lambda t: t == "Second version.").text == "Second version."
    # A positive "not found" for the history route is no history (text_unavailable), never an error.
    harness.fake.fail_next(404, {"error": "Memory not found!"})
    assert c.find_version(mid, lambda t: True) is None
    harness.fake.fail_next(404, {"error": "route not found"})
    with pytest.raises(PlatformError):
        c.find_version(mid, lambda t: True)


def test_find_version_orders_on_created_then_updated(harness):
    """If hosted history mirrors OSS Mem0 (every row with the memory's created_at, updated_at the event
    time, None on ADD), newest first is (created_at, updated_at), whatever order the body lists."""
    mid = harness.write("First version.", {"user_id": "u1"})
    harness.update(mid, "Second version.")
    harness.update(mid, "Third version.")
    rows = harness.fake.histories[mid]
    born = rows[0]["created_at"]
    for i, row in enumerate(rows):
        row["created_at"] = born
        row["updated_at"] = None if i == 0 else f"2026-12-0{i + 1}T09:00:00.000000-08:00"
    rows.reverse()  # the body order must not decide
    rows.insert(1, rows.pop())  # ADD in the middle
    c = harness.connector()
    newest = c.find_version(mid, lambda t: True)
    assert newest is not None and newest.text == "Third version."
    assert newest.store_ts == "2026-12-03T09:00:00.000000-08:00"
    # "Second version." is the newest row's old_memory: that row's stamp, not the older UPDATE's.
    assert c.find_version(mid, lambda t: t == "Second version.").store_ts == newest.store_ts
    first = c.find_version(mid, lambda t: t == "First version.")
    assert first is not None and first.store_ts == "2026-12-02T09:00:00.000000-08:00"


def _ids(c, ids, known) -> list[Observation]:
    out = []
    items = list(c.observe_ids(ids, known))
    assert items[-1] is PAUSE
    for item in items:
        if item is not PAUSE:
            check(item.event, item.kind)
            out.append(item)
    return out


def test_observe_ids_reads_hinted_ids_and_believes_only_the_store(harness):
    live = harness.write("Live.", {"agent_id": "a1"})
    gone = harness.write("Gone.", {"agent_id": "a1"})
    stranger = harness.write("Never known.", {"agent_id": "a1"})
    harness.delete(gone)
    harness.delete(stranger)
    forged = "00000000-0000-4000-8000-000000000000"
    c = harness.connector()
    known = {HASHER.native(live): live, HASHER.native(gone): gone}
    out = _ids(c, [live, gone, stranger, forged, live], known)
    assert [(o.kind, o.native_value, o.event["observation"]) for o in out] == [
        ("version.observed", live, "stream"),
        ("record.absent", gone, "stream"),
    ]
    assert set(out[0].event["scope"]) == {"agent_id"}
    harness.fake.fail_next(503, times=50)
    c2 = harness.connector()
    c2._api = lambda: _fast_failing(harness)  # an outage: raises, never an absence
    with pytest.raises(Exception) as err:
        list(c2.observe_ids([gone], known))
    assert type(err.value).__name__ == "Unavailable"


def _fast_failing(harness):
    from memvoy_connectors.mem0_platform_api import PlatformClient

    return PlatformClient(harness.fake.api_key, harness.fake.url, requests_per_s=0, retry_budget_s=0)


def test_observe_ids_default_works_for_any_connector():
    from memvoy_connectors.testkit import FakeHarness

    h = FakeHarness(HASHER)
    live = h.write("Fake live.", {"user_id": "u1"})
    gone = h.write("Fake gone.", {"user_id": "u1"})
    h.delete(gone)
    out = _ids(h.connector(), [live, gone], {HASHER.native(gone): gone})
    assert [(o.kind, o.native_value) for o in out] == [("version.observed", live), ("record.absent", gone)]


def test_observe_ids_drops_bad_ids_before_the_store_and_caps_each_call(harness):
    """A forged hint: ids that are not valid native values never reach the store, a non-UUID id is not
    sent to Mem0 and does not fail its batch, and one call reads at most OBSERVE_MAX ids."""
    from memvoy_connectors.contract import OBSERVE_MAX

    live = harness.write("Live.", {"agent_id": "a1"})
    c = harness.connector()
    c._api()
    before = len(harness.fake.requests)
    out = _ids(c, ["", "x" * 2000, "not-a-uuid/../ping", live], {})
    assert [(o.kind, o.native_value) for o in out] == [("version.observed", live)]
    assert [p for _, p in harness.fake.requests[before:]] == [f"/v1/memories/{live}/"]
    forged = [str(uuid.UUID(int=i)) for i in range(OBSERVE_MAX + 50)]
    before = len(harness.fake.requests)
    assert _ids(c, forged, {}) == []
    assert len(harness.fake.requests) - before == OBSERVE_MAX and c.ids_over_cap == 50


def test_observe_ids_failing_batch_raises_and_reports_no_absence():
    """get_many failing for a batch: the exception propagates and no known id of it is sent as absent."""
    from memvoy_connectors.testkit import FakeHarness

    h = FakeHarness(HASHER)
    gone = h.write("Fake gone.", {"user_id": "u1"})
    h.delete(gone)
    c = h.connector()

    def outage(native_ids):
        raise ConnectionError

    c.get_many = outage  # type: ignore[method-assign]
    sent = []
    with pytest.raises(ConnectionError):
        for item in c.observe_ids([gone], {HASHER.native(gone): gone}):
            sent.append(item)
    assert sent == []


def test_observe_ids_rechecks_the_project_before_trusting_not_found(harness):
    """A hint names known ids after the key was re-scoped to another project: every GET answers
    "not found", the fresh project check raises, and no record.absent is sent."""
    ids = [harness.write(f"Kept {i}.", {"user_id": "u1"}) for i in range(3)]
    c = harness.connector()
    c._api()  # confirmed once, at start
    harness.fake.project_id, harness.fake.memories = "proj_other", {}
    sent = []
    with pytest.raises(ProjectMismatch):
        for item in c.observe_ids(ids, {HASHER.native(i): i for i in ids}):
            sent.append(item)
    assert not [o for o in sent if o is not PAUSE and o.kind == "record.absent"]


def test_observe_ids_makes_one_request_per_step():
    """No multi_get: each next() reads one id (the host times every call), and the project check
    before the first absence is a step of its own."""
    fake = FakePlatform(realtime=False)
    ids = [fake.add(f"Memory {i}.", user_id="u1") for i in range(30)]
    h = PlatformHarness(fake)
    try:
        for mid in ids[:5]:
            fake.delete(mid)
        c = h.connector()
        c._api()
        counts, before = [], len(fake.requests)
        for _ in c.observe_ids(ids, {HASHER.native(i): i for i in ids}):
            counts.append(len(fake.requests) - before)
            before = len(fake.requests)
        assert counts and max(counts) <= 1
        assert sum(counts) == 30 + 1  # every id, plus one fresh ping
    finally:
        h.close()
