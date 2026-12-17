"""Hosted Mem0 (Mem0 Platform) connector, task d4c95aa8 P3: contract test kit and window reads against
the fake Mem0 Platform API."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

import pytest
from test_connectors_contract import check
from test_sdk_mem0 import HASHER

import memvoy_connectors
from memvoy import _storeref
from memvoy_connectors import PAUSE, Observation
from memvoy_connectors.mem0_platform import Mem0PlatformConnector, UnstableListing
from memvoy_connectors.mem0_platform_api import ProjectMismatch, WriteRefused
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
