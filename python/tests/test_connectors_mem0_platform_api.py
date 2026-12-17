"""Read-only Mem0 Platform client (task d4c95aa8 P2) against the fake Mem0 Platform API."""

from __future__ import annotations

import urllib.request

import pytest

from memvoy_connectors import mem0_platform_api as api
from memvoy_connectors.testkit import CANARY
from memvoy_connectors.testkit.mem0_platform_fake import FakePlatform

EVERYTHING = {"OR": [{"user_id": "*"}, {"agent_id": "*"}, {"app_id": "*"}, {"run_id": "*"}]}


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


@pytest.fixture
def fake():
    f = FakePlatform()
    with f.serve():
        yield f


def client(fake: FakePlatform, clock: Clock | None = None, **kw) -> api.PlatformClient:
    clock = clock or Clock()
    kw.setdefault("requests_per_s", 0)
    return api.PlatformClient(fake.api_key, fake.url, clock=clock, sleep=clock.sleep, **kw)


def test_ping_confirms_project(fake):
    c = client(fake)
    assert c.confirm_project(None) == ("org_fake1", "proj_fake1")
    assert c.confirm_project("proj_fake1") == ("org_fake1", "proj_fake1")
    with pytest.raises(api.ProjectMismatch):
        c.confirm_project("proj_other")


def test_list_pages_and_filters(fake):
    for i in range(450):
        fake.add(
            f"{CANARY} {i}",
            user_id="u1" if i % 2 else None,
            agent_id="a1" if i % 3 == 0 else None,
            app_id="app" if i % 2 == 0 and i % 3 else None,
        )
    c = client(fake)
    pages = [c.list_memories(EVERYTHING, p) for p in (1, 2, 3)]
    assert [len(p.results) for p in pages] == [200, 200, 50]
    assert [p.has_next for p in pages] == [True, True, False]
    assert {p.count for p in pages} == {450}
    ids = {r["id"] for p in pages for r in p.results}
    assert len(ids) == 450
    cut = pages[0].results[99]["updated_at"]
    later = c.list_memories({"AND": [EVERYTHING, {"updated_at": {"gt": cut}}]}, 1)
    assert later.count == 350
    with pytest.raises(ValueError):
        c.list_memories(EVERYTHING, 1, page_size=201)


def test_get_found_deleted_and_history(fake):
    mid = fake.add(CANARY, user_id="u1", run_id="r1")
    fake.update(mid, CANARY + " v2")
    c = client(fake)
    rec = c.get_memory(mid)
    assert rec is not None and rec["session_id"] == "r1" and rec["agent_id"] is None
    assert [h["event"] for h in c.history(mid)] == ["ADD", "UPDATE"]
    fake.delete(mid)
    assert c.get_memory(mid) is None  # positive "Memory not found!"
    assert [h["event"] for h in c.history(mid)] == ["ADD", "UPDATE", "DELETE"]
    assert {e["type"] for e in c.entities().results} == set()  # nothing left in the project


def test_only_a_positive_not_found_reads_as_absent(fake):
    mid = fake.add(CANARY, user_id="u1")
    fake.delete(mid)
    fake.fail_next(404, {"detail": "Not found."})  # e.g. a wrong route or project, not "memory not found"
    with pytest.raises(api.UnexpectedResponse):
        client(fake).get_memory(mid)
    wrong_key = api.PlatformClient("wrong", fake.url, requests_per_s=0)
    with pytest.raises(api.AuthFailed):
        wrong_key.get_memory(mid)
    fake.fail_next(503, times=50)
    with pytest.raises(api.Unavailable):
        client(fake).get_memory(mid)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/v3/memories/add/"),
        ("PUT", "/v1/memories/abc/"),
        ("DELETE", "/v1/memories/abc/"),
        ("DELETE", "/v1/memories/"),
        ("PUT", "/v1/batch/"),
        ("POST", "/api/v1/webhooks/projects/proj_fake1/"),
        ("GET", "/v1/memories/../ping/"),
    ],
)
def test_write_routes_are_refused_before_any_io(fake, method, path):
    with pytest.raises(api.WriteRefused):
        client(fake)._request(method, path)
    assert fake.requests == []


def test_429_retries_after_retry_after_then_gives_up(fake):
    fake.add(CANARY, user_id="u1")
    clock = Clock()
    c = client(fake, clock)
    fake.fail_next(429, retry_after="2")
    assert c.list_memories(EVERYTHING, 1).count == 1
    assert clock.sleeps == [2.0] and c.rate_limited == 1 and c.requests == 2
    fake.fail_next(429, retry_after="10", times=5)
    with pytest.raises(api.RateLimited):
        c.list_memories(EVERYTHING, 1)  # 10 + 10 would pass the 15 s budget


def test_request_bucket_paces_calls(fake):
    clock = Clock()
    c = client(fake, clock, requests_per_s=2)
    for _ in range(3):
        c.ping()
    assert sum(clock.sleeps) == pytest.approx(1.0)
    assert c.requests == 3


def test_endpoint_rules():
    with pytest.raises(api.InsecureEndpoint):
        api.PlatformClient("k", "http://api.mem0.ai")
    with pytest.raises(api.UnexpectedResponse):
        api.PlatformClient("k", "ftp://api.mem0.ai")
    api.PlatformClient("k", "http://127.0.0.1:9")
    api.PlatformClient("k", "http://[::1]:9")
    api.PlatformClient("k", "https://api.mem0.ai/")


def test_redirect_is_not_followed(fake):
    fake.fail_next(302)
    with pytest.raises(api.UnexpectedResponse):
        client(fake).ping()


def test_errors_and_repr_carry_no_text_or_key(fake):
    mid = fake.add(CANARY, user_id="u1")
    c = api.PlatformClient(fake.api_key, fake.url, requests_per_s=0)
    assert fake.api_key not in repr(c)
    fake.fail_next(200, CANARY)  # a body of the wrong shape that holds text
    with pytest.raises(api.UnexpectedResponse) as err:
        c.get_memory(mid)
    assert err.value.args == () and str(err.value) == ""
    assert err.value.__cause__ is None and (err.value.__context__ is None or err.value.__suppress_context__)
    with pytest.raises(ValueError):
        c.get_memory("../v1/ping")


def test_environment_proxy_is_not_used():
    """HTTP(S)_PROXY / ALL_PROXY in memvoy-data's environment never receive the key: the opener has
    no proxy handler (urllib's default one reads the environment when an opener is built)."""
    assert not [h for h in api._OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]
