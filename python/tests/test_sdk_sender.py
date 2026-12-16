"""Queue and sender against a mock collector (issue #24, design task 22: "Mock collector tests for every
response"). Responses follow design 8.1: 202, 400, 401, 413, 429, 503, plus network errors."""

from __future__ import annotations

import contextlib
import http.server
import json
import logging
import os
import random
import socket
import ssl
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest
import zstandard
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from memvoy import _config, _producer
from memvoy._errors import InvalidEventError, RequestDeadlineError

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas" / "v1"
KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
TOKEN = "CANARY-token-sender-7f3a"
CANARY = "CANARY-sender-7f3a"

_SCHEMA_DOCS = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(SCHEMAS.rglob("*.json"))]
_REGISTRY = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in _SCHEMA_DOCS)
BATCH = Draft202012Validator(
    json.loads((SCHEMAS / "batch.json").read_text(encoding="utf-8")), registry=_REGISTRY
)


DROPPED_PAST_HIGHEST: list[tuple[str, dict]] = []  # (test that made the collector, header); conftest.py


class Collector:
    """Scripted /v1/ingest: each request takes the next scripted reply (default 202)."""

    def __init__(self) -> None:
        self.script: list[tuple[int, dict[str, str], bytes] | str] = []
        self.batches: list[dict] = []
        self.headers: list[dict[str, str]] = []
        self.peers: list[tuple[str, int]] = []  # client address per batch: a new port is a new connection
        self.body_delays: list[float] = []  # per request: seconds between the reply headers and body
        self.cond = threading.Condition()
        collector = self
        self.test = os.environ.get("PYTEST_CURRENT_TEST", "?").rsplit(" ", 1)[0]

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802 - http.server API
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                with collector.cond:
                    reply = collector.script.pop(0) if collector.script else (202, {}, b"{}")
                if reply == "disconnect":
                    self.close_connection = True
                    self.connection.close()
                    return
                status, headers, body = reply
                with collector.cond:
                    collector.headers.append(dict(self.headers))
                    collector.peers.append(self.client_address)
                    batch = json.loads(zstandard.ZstdDecompressor().decompress(raw, max_output_size=1 << 24))
                    batch["_status"] = status
                    head = batch.get("batch", {})
                    if any(r[1] > head.get("highest_seq_assigned", -1) for r in head.get("dropped", [])):
                        DROPPED_PAST_HIGHEST.append(
                            (collector.test, head)
                        )  # the collector refuses such a header whole
                    collector.batches.append(batch)
                    collector.cond.notify_all()
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                with collector.cond:
                    delay = collector.body_delays.pop(0) if collector.body_delays else 0.0
                time.sleep(delay)  # the client waits inside resp.read()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def wait_for(self, pred, timeout: float = 5.0) -> None:
        with self.cond:
            assert self.cond.wait_for(lambda: pred(self.batches), timeout), self.batches

    def accepted_seqs(self) -> list[int]:
        return sorted(e["seq"] for b in self.batches if b["_status"] == 202 for e in b["events"])


def eventually(pred, timeout: float = 5.0) -> None:
    """Wait for sender-side state (the collector sees a batch before the sender sees the reply)."""
    done = threading.Event()
    for _ in range(int(timeout / 0.005)):
        if pred():
            return
        done.wait(0.005)
    assert pred()


@pytest.fixture
def collector():
    c = Collector()
    yield c
    c.server.shutdown()


@pytest.fixture(autouse=True)
def spill_dir(tmp_path, monkeypatch):
    """Every producer in these tests spills under tmp_path, never into the real cache directory."""
    d = tmp_path / "spill"
    monkeypatch.setattr(sys.modules[__name__], "SPILL_DIR", str(d))
    return d


SPILL_DIR = ""


def make(collector: Collector, **settings) -> _producer.Producer:
    env = {"MEMVOY_ENDPOINT": collector.url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = SPILL_DIR
    s = _config.resolve(env, dict({"agent": "support", "flush_ms": 10}, **settings))
    assert s.enabled
    knobs = {"heartbeat_s": 60.0, "backoff_base_s": 0.01, "schema_retry_s": 0.05}
    return _producer.Producer(s, rng=random.Random(7), **knobs)


def event(i: int = 0) -> dict[str, object]:
    return {
        "kind": "run.start",
        "ts": "2026-12-12T15:02:11.204113Z",
        "agent": "support",
        "run": {"ref": f"run-{i}", "link_source": "explicit"},
        "framework": "none",
    }


@pytest.fixture
def started():
    producers: list[_producer.Producer] = []

    def start(p: _producer.Producer) -> _producer.Producer:
        producers.append(p)
        p.start()
        return p

    yield start
    for p in producers:
        p.stop()


def test_202_delivers_valid_batches_with_contiguous_seqs(collector, started):
    p = started(make(collector, batch_events=3))
    for i in range(7):
        p.capture(event(i))
    collector.wait_for(lambda bs: sum(len(b["events"]) for b in bs) == 7)
    assert collector.accepted_seqs() == list(range(7))
    for b in collector.batches:
        status = b.pop("_status")
        assert status == 202
        BATCH.validate(b)
        assert len(b["events"]) <= 3
        assert b["batch"]["seq_from"] == min(e["seq"] for e in b["events"])
        assert b["batch"]["seq_to"] == max(e["seq"] for e in b["events"])
        assert b["producer"]["id"] == p.id and b["producer"]["kind"] == "sdk"
        assert b["producer"]["agent"] == "support" and b["producer"]["max_buffer_events"] == 10_000
        assert b["producer"]["agent_source"] == "env"
        assert b["producer"]["host_hash"].startswith("k1:") and b["batch"]["priority"] == "live"
    h = collector.headers[0]
    assert h["Authorization"] == "Bearer " + TOKEN and h["Content-Encoding"] == "zstd"
    assert h["Content-Type"] == "application/vnd.memvoy.batch+json"
    eventually(lambda: p.status()["in_flight"] == 0 and p.status()["queued"] == 0)


def test_400_discards_and_reports_dropped_range(collector, started):
    collector.script.append((400, {}, b'{"error":"schema_invalid","event_seq":1}'))
    p = started(make(collector, batch_events=3))
    for i in range(3):
        p.capture(event(i))
    collector.wait_for(lambda bs: len(bs) == 1)
    p.capture(event(3))
    collector.wait_for(lambda bs: len(bs) == 2)
    second = collector.batches[1]
    assert [e["seq"] for e in second["events"]] == [3]
    assert second["batch"]["dropped"] == [[0, 2]]
    p.capture(event(4))
    collector.wait_for(lambda bs: len(bs) == 3)
    assert collector.batches[2]["batch"]["dropped"] == []  # acknowledged by the 202
    assert p.status()["dropped"] == 3


def test_400_unsupported_schema_version_keeps_and_retries(collector, started):
    collector.script.append((400, {}, b'{"error":"unsupported_schema_version"}'))
    p = started(make(collector))
    p.capture(event())
    collector.wait_for(lambda bs: len(bs) == 2)
    assert [b["_status"] for b in collector.batches] == [400, 202]
    assert collector.accepted_seqs() == [0] and p.status()["dropped"] == 0


@pytest.mark.parametrize(
    "reply",
    [
        (401, {}, b'{"error":"invalid_token"}'),
        (429, {"Retry-After": "0"}, b""),
        (503, {"Retry-After": "0"}, b""),
        (500, {}, b""),
        "disconnect",
    ],
    ids=["401", "429", "503", "500", "network"],
)
def test_retryable_responses_resend_the_same_events(collector, started, reply):
    collector.script.extend([reply, reply])
    p = started(make(collector, batch_events=5))
    for i in range(5):
        p.capture(event(i))
    collector.wait_for(lambda bs: any(b["_status"] == 202 for b in bs))
    assert collector.accepted_seqs() == list(range(5))
    eventually(lambda: p.status()["in_flight"] == 0)
    assert p.status()["dropped"] == 0


def test_403_agent_unverified_is_kept_retried_and_named_in_the_warning(collector, started, caplog):
    """platform#67: a multi-name agent token gets 403 agent_unverified; the events wait in the spill
    file (not dropped) until the operator fixes the token, and the warning says why."""
    caplog.set_level(logging.WARNING, logger="memvoy")
    body = b'{"error": "agent_unverified", "hint": "use a per-agent token"}'
    collector.script.extend([(403, {}, body), (403, {}, body)])
    p = started(make(collector, batch_events=3))
    for i in range(3):
        p.capture(event(i))
    collector.wait_for(lambda bs: any(b["_status"] == 202 for b in bs))
    assert collector.accepted_seqs() == [0, 1, 2]
    eventually(lambda: p.status()["in_flight"] == 0)
    assert p.status()["dropped"] == 0
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert sum("agent_unverified" in w for w in warnings) == 1  # once per back-off episode
    assert not any("send failed" in w for w in warnings)


def test_413_splits_and_single_event_is_dropped(collector, started):
    too_large = (413, {}, b'{"error":"too_large","max_events":500,"max_bytes":8388608}')
    collector.script.extend([too_large, (202, {}, b"{}"), too_large])  # 4 -> [0,1] ok, [2,3] too large
    collector.script.extend([(202, {}, b"{}"), too_large])  # [2] ok, [3] too large -> dropped
    p = started(make(collector, batch_events=4))
    for i in range(4):
        p.capture(event(i))
    collector.wait_for(lambda bs: len(bs) == 5)
    assert [len(b["events"]) for b in collector.batches] == [4, 2, 2, 1, 1]
    assert collector.accepted_seqs() == [0, 1, 2]
    p.capture(event(4))
    collector.wait_for(lambda bs: len(bs) == 6)
    assert collector.batches[5]["batch"]["dropped"] == [[3, 3]]


def test_queue_full_drops_and_reports_exact_seqs(collector, started):
    p = make(collector, queue_events=3, batch_events=10)
    for i in range(5):
        p.capture(event(i))  # seqs 3 and 4 do not fit
    assert p.status()["queued"] == 3 and p.status()["dropped"] == 2
    started(p)
    collector.wait_for(lambda bs: len(bs) >= 1)
    first = collector.batches[0]
    assert [e["seq"] for e in first["events"]] == [0, 1, 2]
    assert first["batch"]["dropped"] == [[3, 4]] and first["batch"]["highest_seq_assigned"] == 4


def test_heartbeat_when_idle(collector, started):
    p = make(collector)
    p._heartbeat_s = 0.05
    p.capture(event())
    started(p)
    collector.wait_for(lambda bs: len(bs) >= 2)
    hb = collector.batches[1]
    assert hb["events"] == []
    assert hb["batch"]["seq_from"] == hb["batch"]["seq_to"] == hb["batch"]["highest_seq_assigned"] == 0
    hb.pop("_status")
    BATCH.validate(hb)


def test_unserializable_or_malformed_event_leaves_no_seq_hole(collector):
    p = make(collector)
    with pytest.raises(TypeError):
        p.capture({"kind": "run.start", "bad": object()})
    for bad in ({}, dict(event(), seq=5)):
        with pytest.raises(InvalidEventError):
            p.capture(bad)
    p.capture(event())
    assert p._queue[0][0] == 0


def test_backoff_is_full_jitter_capped_and_honours_retry_after():
    rng = random.Random(1)
    for attempt in range(12):
        d = _producer.backoff_delay(attempt, None, rng, 0.5)
        assert 0.0 <= d <= min(60.0, 0.5 * 2**attempt)
    assert _producer.backoff_delay(0, 30.0, rng, 0.5) >= 30.0
    assert _producer.parse_retry_after("7") == 7.0
    assert _producer.parse_retry_after("99999") == 3600.0
    for bad in (None, "", "-1", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT", "١"):
        assert _producer.parse_retry_after(bad) is None


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b'{"error":"schema_invalid"}', "schema_invalid"),
        (b'{"error":"a","error":"unsupported_schema_version"}', None),  # duplicate key
        (b'{"Error":"unsupported_schema_version"}', None),  # miscased key
        (b'{"error":1}', None),
        (b"[]", None),
        (b"\xff", None),
        (b"", None),
    ],
)
def test_error_code_parsed_strictly(body, code):
    assert _producer.error_code(body) == code


def test_ranges():
    assert _producer.to_ranges([5, 1, 2, 3, 9, 2]) == [[1, 3], [5, 5], [9, 9]]
    assert _producer._merge([[4, 6], [1, 3], [8, 8]]) == [[1, 6], [8, 8]]


def test_no_token_or_event_values_in_logs(collector, started, caplog):
    caplog.set_level(logging.DEBUG, logger="memvoy")
    collector.script.extend([(503, {}, CANARY.encode()), (400, {}, b'{"error":"' + CANARY.encode() + b'"}')])
    p = started(make(collector, batch_events=1))
    ev = event()
    ev["run"] = {"ref": CANARY, "link_source": "explicit"}
    p.capture(ev)
    collector.wait_for(lambda bs: len(bs) >= 2)
    assert TOKEN not in caplog.text and CANARY not in caplog.text
    assert CANARY not in repr(p.status())


def test_process_producer_is_lazy_and_single(collector, monkeypatch):
    monkeypatch.setattr(_producer, "_producer", None)
    disabled = _config.resolve({}, {})
    assert _producer.get(disabled) is None and _producer._producer is None
    env = {"MEMVOY_ENDPOINT": collector.url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = SPILL_DIR
    s = _config.resolve(env, {"flush_ms": 10})
    p = _producer.get(s)
    try:
        assert p is not None and _producer.get(s) is p
        p.capture(event())
        collector.wait_for(lambda bs: len(bs) == 1)
        assert collector.batches[0]["producer"]["agent"] == "unknown"  # none configured (design 9.2)
        assert "agent_source" not in collector.batches[0]["producer"]  # absent = unknown (design 5.1)
    finally:
        assert p is not None
        p.stop()


def test_long_outage_keeps_drop_bookkeeping_flat(collector, started, spill_dir):
    """Review #38-1: caller-side drops are kept as ranges, merged during retries too (spill unwritable,
    so every event of the outage is dropped). A second range can exist for a moment (the sender frees
    capacity after its merge in the same step), never more: the bookkeeping does not grow with drops."""
    spill_dir.write_bytes(b"")  # a file where the directory should be
    collector.script.extend([(503, {"Retry-After": "0"}, b"")] * 100_000)
    p = started(make(collector, queue_events=5, batch_events=5))
    peak = 0
    for i in range(50_000):
        p.capture(event(i))
        with p._lock:
            peak = max(peak, len(p._caller_dropped))
    assert peak <= 2
    eventually(lambda: p.status()["dropped"] == 50_000)
    assert len(p._dropped_ranges) <= 1


def test_no_tls_or_hostname_work_on_the_caller_thread(monkeypatch):
    """Review #38-2: get()/capture() only build cheap state; the sender thread builds the transport."""
    threads: list[str] = []
    real_ctx, real_host = ssl.create_default_context, socket.gethostname

    def ctx(*args, **kwargs):
        threads.append(threading.current_thread().name)
        return real_ctx(*args, **kwargs)

    def host():
        threads.append(threading.current_thread().name)
        return real_host()

    monkeypatch.setattr(ssl, "create_default_context", ctx)
    monkeypatch.setattr(socket, "gethostname", host)
    monkeypatch.setattr(_producer, "_producer", None)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    env = {"MEMVOY_ENDPOINT": f"https://127.0.0.1:{port}", "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = SPILL_DIR
    p = _producer.get(_config.resolve(env, {"flush_ms": 10}))
    assert p is not None
    try:
        p.capture(event())
        assert threads == []
        eventually(lambda: len(threads) >= 2)
        assert set(threads) == {"memvoy-sender"}
    finally:
        p.stop()


class DripServer:
    """Answers every request with `prefix` at once, then one byte every 50 ms, forever (each read
    succeeds, the total never ends)."""

    def __init__(self, prefix: bytes = b"") -> None:
        self.prefix = prefix
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._drip, args=(conn,), daemon=True).start()

    def _drip(self, conn: socket.socket) -> None:
        conn.recv(65536)
        with contextlib.suppress(OSError):  # the client hangs up when its deadline fires
            conn.sendall(self.prefix)
            for b in b"HTTP/1.1 202 Accepted\r\nX-Slow: "[len(self.prefix) :] + b"a" * 10_000:
                if self.stop.wait(0.05):
                    break
                conn.sendall(bytes([b]))
        conn.close()

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


def test_whole_request_deadline_with_drip_server():
    """Review #38-3: a server that keeps every read alive still cannot hold a request past 5 s."""
    drip = DripServer()
    try:
        env = {"MEMVOY_ENDPOINT": drip.url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
        env["MEMVOY_SPILL_DIR"] = SPILL_DIR
        s = _config.resolve(env, {})
        transport = _producer.HttpTransport(s, deadline_s=0.3)
        t0 = time.monotonic()
        with pytest.raises(RequestDeadlineError):
            transport.post(b"x")
        assert time.monotonic() - t0 < 2.0
        p = _producer.Producer(s, transport=transport, backoff_base_s=0.01, rng=random.Random(3))
        p.capture(event())
        p.start()
        try:
            eventually(lambda: p.status()["last_error_class"] == "RequestDeadlineError")
            eventually(lambda: p.status()["spill_bytes"] > 0)  # kept for retry, not dropped
            assert p.status()["dropped"] == 0 and p.status()["in_flight"] == 0
        finally:
            p.stop()
    finally:
        drip.close()


@pytest.mark.parametrize(
    "prefix",
    [
        b"HTTP/1.1 202 Accepted\r\nX-Slow: ",  # status line complete, headers cut off by the watchdog
        b'HTTP/1.1 400 Bad Request\r\nContent-Length: 40\r\n\r\n{"error":"unsup',  # truncated body
    ],
    ids=["cut-202", "cut-400"],
)
def test_reply_cut_by_deadline_is_retried_not_trusted(prefix):
    """Review #38 minor: a reply truncated by the watchdog is never taken as a 202 or a 400."""
    drip = DripServer(prefix)
    try:
        env = {"MEMVOY_ENDPOINT": drip.url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
        env["MEMVOY_SPILL_DIR"] = SPILL_DIR
        transport = _producer.HttpTransport(_config.resolve(env, {}), deadline_s=0.3)
        with pytest.raises(RequestDeadlineError):
            transport.post(b"x")
    finally:
        drip.close()


def test_ack_subtracts_interval_wise():
    """Review #38-4: ranges merged after sending still lose exactly the acknowledged part."""
    assert _producer.subtract([[0, 5]], [[0, 2]]) == [[3, 5]]
    assert _producer.subtract([[0, 9]], [[2, 3], [6, 6]]) == [[0, 1], [4, 5], [7, 9]]
    assert _producer.subtract([[0, 2], [7, 8]], [[0, 8]]) == []
    assert _producer.subtract([[4, 4]], [[0, 2]]) == [[4, 4]]


def test_ack_after_merge_does_not_resend_acked_ranges(collector):
    p = make(collector)
    p._dropped_ranges = [[0, 1]]
    batch = _producer._Batch([])
    p._body(batch)  # this send reports [0, 1]
    p._add_dropped([2])  # a new drop merges while the batch is in flight -> [0, 2]
    assert p._dropped_ranges == [[0, 2]]
    p._acknowledged(batch)
    assert p._dropped_ranges == [[2, 2]]


def test_deferred_finish_runs_on_the_sender_thread(collector, started):
    """Review #45-1: text hashing is deferred to the sender; the caller only queues the event."""
    threads: list[str] = []

    def finish(e: dict) -> None:
        threads.append(threading.current_thread().name)
        e["framework"] = "mem0"

    p = make(collector)
    p.capture(event(0), finish, 10)
    assert threads == [] and p._deferred_chars == 10
    started(p)
    collector.wait_for(lambda bs: len(bs) == 1)
    assert threads == ["memvoy-sender"] and p._deferred_chars == 0
    assert collector.batches[0]["events"][0]["framework"] == "mem0"
    assert collector.batches[0]["events"][0]["seq"] == 0


def test_deferred_finish_failure_is_an_exact_drop(collector, started):
    def boom(e: dict) -> None:
        raise ValueError(CANARY)

    p = make(collector)
    p.capture(event(0))
    p.capture(event(1), boom, 1)
    p.capture(event(2))
    started(p)
    collector.wait_for(lambda bs: len(bs) == 1)
    assert [e["seq"] for e in collector.batches[0]["events"]] == [0, 2]
    assert collector.batches[0]["batch"]["dropped"] == [[1, 1]]  # known before the batch was built
    eventually(lambda: p.status()["dropped"] == 1)


def test_deferred_text_is_bounded_by_exact_drops(collector, monkeypatch):
    """Review #45 round 2: past MAX_DEFERRED_CHARS waiting (a collector outage), an event with text is
    dropped with its seq, like a full queue: the caller never hashes, memory stays bounded."""
    monkeypatch.setattr(_producer, "MAX_DEFERRED_CHARS", 100)
    ran: list[int] = []
    p = make(collector)
    p.capture(event(0), lambda e: ran.append(0), 80)
    p.capture(event(1), lambda e: ran.append(1), 80)
    p.capture(event(2))  # no text: still queued
    p.capture(event(3), lambda e: ran.append(3), 20)  # fits exactly
    assert ran == [] and p._deferred_chars == 100
    assert [s for s, _ in p._queue] == [0, 2, 3] and p._caller_dropped == [[1, 1]]
    assert p.status()["dropped"] == 1


def test_full_queue_drops_before_any_text_work(collector):
    ran: list[int] = []
    p = make(collector, queue_events=1)
    p.capture(event(0))
    p.capture(event(1), lambda e: ran.append(1), 10)
    assert ran == [] and p._deferred_chars == 0 and p._caller_dropped == [[1, 1]]


def test_collector_flags_dropped_past_highest():
    """Self-test of the conftest guard: a header with dropped [[0, 5]] and highest 2 is recorded."""
    collector = Collector()
    try:
        for dropped in ([[0, 2]], [[0, 5]]):
            batch = {"batch": {"highest_seq_assigned": 2, "dropped": dropped}, "events": []}
            body = zstandard.ZstdCompressor().compress(json.dumps(batch).encode())
            req = urllib.request.Request(collector.url + "/v1/ingest", body, method="POST")
            urllib.request.urlopen(req, timeout=5).read()
        assert [h for _, h in DROPPED_PAST_HIGHEST] == [{"highest_seq_assigned": 2, "dropped": [[0, 5]]}]
        assert DROPPED_PAST_HIGHEST[0][0].endswith("::test_collector_flags_dropped_past_highest")
    finally:
        DROPPED_PAST_HIGHEST.clear()
        collector.server.shutdown()
