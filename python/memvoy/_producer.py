"""Bounded event queue and background sender (design 9.8, 9.10; collector responses 8.1).

Caller thread: serialize the event (orjson), assign its `seq` and append it to a bounded deque; when the
buffer is full the seq is recorded as dropped. Nothing else happens on the caller's thread (P5).

Sender thread (daemon): takes up to `batch_events` events or waits up to `flush_ms`, wraps them in the
batch envelope (5.1), compresses with zstd and POSTs to /v1/ingest. Responses:
  202       acknowledged: forget the events and the dropped ranges this batch reported
  400       discard the events and report their seqs as dropped; `unsupported_schema_version` keeps
            the batch and retries hourly
  413       split the batch in two and resend; a single event that is still too large is dropped
  401, 429, 503, other statuses, network errors: keep the batch and retry with full-jitter backoff,
            honouring Retry-After
An empty batch (heartbeat) goes out when nothing was sent for `heartbeat_s`. Spill files (#25), fork,
atexit and flush (#26) build on this class.
"""

from __future__ import annotations

import http.client
import json
import logging
import random
import socket
import ssl
import threading
import time
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

import orjson
import zstandard

from ._config import Settings
from ._errors import InvalidEventError, RequestDeadlineError
from ._ulid import new_ulid
from ._version import SDK_NAME

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
HEARTBEAT_S = 30.0
CONNECT_TIMEOUT_S = 2.0
IO_TIMEOUT_S = 5.0
REQUEST_DEADLINE_S = 5.0  # whole request, connect to last response byte (design 9.8 "5 s total")
BACKOFF_BASE_S = 0.5
BACKOFF_CAP_S = 60.0
SCHEMA_RETRY_S = 3600.0
MAX_RETRY_AFTER_S = 3600.0
MAX_DROPPED_RANGES = 1000  # schemas/v1/defs.json seq_ranges maxItems
MAX_RESPONSE_BYTES = 64 * 1024
CONTENT_TYPE = "application/vnd.memvoy.batch+json"
MAX_DEFERRED_CHARS = 16 * 1024 * 1024  # text waiting for sender-side hashing (str: 1-4 bytes a char)


def _utc_now(clock: Callable[[], float]) -> str:
    return datetime.fromtimestamp(clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def to_ranges(seqs: list[int]) -> list[list[int]]:
    """Sorted, merged [from, to] ranges of a list of seqs."""
    out: list[list[int]] = []
    for s in sorted(set(seqs)):
        if out and s == out[-1][1] + 1:
            out[-1][1] = s
        else:
            out.append([s, s])
    return out


def backoff_delay(attempt: int, retry_after: float | None, rng: random.Random, base: float) -> float:
    """Full jitter, random(0, min(60 s, base * 2^attempt)), but never sooner than Retry-After."""
    jitter = rng.uniform(0.0, min(BACKOFF_CAP_S, base * (2 ** min(attempt, 32))))
    return max(jitter, retry_after or 0.0)


def parse_retry_after(value: str | None) -> float | None:
    """Delta-seconds only (design 8.1), clamped to an hour; anything else is ignored."""
    if value is None or not value.strip().isascii() or not value.strip().isdigit():
        return None
    return min(float(value.strip()), MAX_RETRY_AFTER_S)


def error_code(body: bytes) -> str | None:
    """The `error` code of a collector error body, parsed strictly (P6): one JSON object, no duplicate
    keys, `error` a string. Anything else yields None."""

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        d = dict(pairs)
        if len(d) != len(pairs):
            raise ValueError("duplicate key")
        return d

    try:
        doc = json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicates)
    except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
        return None
    code = doc.get("error") if isinstance(doc, dict) else None
    return code if isinstance(code, str) else None


@dataclass
class Response:
    status: int
    retry_after: str | None = None
    body: bytes = b""


class HttpTransport:
    """One keep-alive connection to the collector, used only by the sender thread."""

    def __init__(self, settings: Settings, deadline_s: float = REQUEST_DEADLINE_S) -> None:
        """Cheap: parses the endpoint only. The TLS context (which reads CA files) is built on the
        first connect, on the sender thread (P5)."""
        assert settings.endpoint is not None and settings.token is not None
        parts = urlsplit(settings.endpoint)
        self._https = parts.scheme == "https"
        self._host = parts.hostname or ""
        self._port = parts.port
        self._path = parts.path.rstrip("/") + "/v1/ingest"
        self._headers = {
            "Authorization": "Bearer " + settings.token,
            "Content-Type": CONTENT_TYPE,
            "Content-Encoding": "zstd",
            "User-Agent": SDK_NAME,
        }
        self._tls_ca = settings.tls_ca
        self._ssl: ssl.SSLContext | None = None
        self._deadline_s = deadline_s
        self._conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        conn: http.client.HTTPConnection
        if self._https:
            if self._ssl is None:
                self._ssl = ssl.create_default_context(cafile=self._tls_ca)
            conn = http.client.HTTPSConnection(
                self._host, self._port, timeout=CONNECT_TIMEOUT_S, context=self._ssl
            )
        else:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=CONNECT_TIMEOUT_S)
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(IO_TIMEOUT_S)
        return conn

    def post(self, body: bytes) -> Response:
        """One request under a whole-request deadline: a watchdog timer shuts the socket down when it
        expires, and the request then fails with RequestDeadlineError (a TimeoutError)."""
        expired = threading.Event()

        def expire() -> None:
            expired.set()
            conn = self._conn
            sock = conn.sock if conn is not None else None
            if sock is not None:
                with suppress(OSError):  # already closed by the sender thread
                    sock.shutdown(socket.SHUT_RDWR)

        timer = threading.Timer(self._deadline_s, expire)
        timer.daemon = True
        timer.start()
        try:
            if self._conn is None:
                self._conn = self._connect()
            if expired.is_set():
                raise RequestDeadlineError("request deadline exceeded")
            self._conn.request("POST", self._path, body=body, headers=self._headers)
            resp = self._conn.getresponse()
            data = resp.read(MAX_RESPONSE_BYTES)
            if expired.is_set():
                # The watchdog shut the socket: http.client may have taken EOF as the end of the
                # headers or body, so a 202 or a 400 code read now could be a truncated reply.
                raise RequestDeadlineError("request deadline exceeded")
            result = Response(resp.status, resp.getheader("Retry-After"), data)
            if resp.will_close or not resp.isclosed():
                self.close()  # server closes, or an oversized body we did not read
            return result
        except (OSError, http.client.HTTPException):
            self.close()
            if expired.is_set():
                raise RequestDeadlineError("request deadline exceeded") from None
            raise
        except BaseException:
            self.close()
            raise
        finally:
            timer.cancel()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


@dataclass
class _Pending:
    """An event whose content hashes and fingerprints the sender thread computes (design 9.9)."""

    event: dict[str, object]
    finish: Callable[[dict[str, object]], None]
    size: int


@dataclass
class _Batch:
    events: list[tuple[int, bytes]]
    priority: str = "live"
    reported: list[list[int]] = field(default_factory=list)  # dropped ranges this send carried


class Producer:
    """One per process (a forked child gets its own, #26). Thread-safe `capture`; one sender thread."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: HttpTransport | None = None,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
        heartbeat_s: float = HEARTBEAT_S,
        backoff_base_s: float = BACKOFF_BASE_S,
        schema_retry_s: float = SCHEMA_RETRY_S,
    ) -> None:
        assert settings.enabled and settings.hasher is not None
        self.id = new_ulid()
        self._settings = settings
        self._capacity = settings.queue_events
        self._batch_events = settings.batch_events
        self._flush_s = settings.flush_ms / 1000.0
        self._transport = transport  # built on the sender thread at the first send (P5)
        self._clock = clock
        self._rng = rng or random.Random()
        self._heartbeat_s = heartbeat_s
        self._backoff_base_s = backoff_base_s
        self._schema_retry_s = schema_retry_s
        self._compressor = zstandard.ZstdCompressor(level=3)
        self._started_at = _utc_now(clock)
        self._producer_header: dict[str, object] | None = None  # built on the sender thread
        # Shared with caller threads; guarded by _lock (held for a few hundred ns, never during I/O).
        self._lock = threading.Lock()
        self._queue: deque[tuple[int, bytes | _Pending]] = deque()
        self._deferred_chars = 0
        self._next_seq = 0
        self._in_flight = 0  # events taken by the sender and not yet acknowledged or discarded
        self._caller_dropped: list[list[int]] = []  # ranges, so a long outage costs O(1) memory
        # Sender-thread state.
        self._retry: deque[_Batch] = deque()
        self._dropped_ranges: list[list[int]] = []  # known drops not yet acknowledged by a 202
        self._attempt = 0
        self._next_attempt = 0.0
        self._last_send = time.monotonic()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.dropped_total = 0
        self.last_status: int | None = None
        self.last_error_class: str | None = None

    # ---- caller thread ---------------------------------------------------------------------------

    def capture(
        self,
        event: dict[str, object],
        finish: Callable[[dict[str, object]], None] | None = None,
        size: int = 0,
    ) -> None:
        """Queue one event built by an allowlisted builder (it must have `kind` and no `seq`).

        Serialization happens before a seq is taken, so an event that cannot be serialized leaves no
        hole in the numbering. Raises only for such an event (the hook boundary catches it).

        `finish` completes the event on the sender thread: content hashes and fingerprints of `size`
        characters of text, which cost far more than the 1 ms caller budget (design 9.9). The event is
        then serialized there; a failure is reported as a dropped seq. An event whose text would take the
        waiting text past MAX_DEFERRED_CHARS is dropped like one that finds the queue full (an exact
        gap): during an outage the caller never hashes, and memory stays bounded."""
        if "seq" in event:
            raise InvalidEventError("event must not carry seq")
        item: bytes | _Pending
        if finish is None:
            body = orjson.dumps(event)
            if len(body) <= 2 or not body.startswith(b'{"'):
                raise InvalidEventError("event must be a non-empty object")
        elif not isinstance(event, dict) or not event:
            raise InvalidEventError("event must be a non-empty object")
        with self._lock:
            seq = self._next_seq
            self._next_seq = seq + 1
            full = len(self._queue) + self._in_flight >= self._capacity
            if full or (finish is not None and self._deferred_chars + size > MAX_DEFERRED_CHARS):
                dropped = self._caller_dropped
                if dropped and dropped[-1][1] == seq - 1:
                    dropped[-1][1] = seq
                else:
                    dropped.append([seq, seq])
                self.dropped_total += 1
                return
            if finish is None:
                item = b'{"seq":%d,' % seq + body[1:]
            else:
                item = _Pending(event, finish, size)
                self._deferred_chars += size  # checked and reserved under one lock hold
            self._queue.append((seq, item))
            full = len(self._queue) >= self._batch_events
        if full:
            self._wake.set()

    # ---- lifecycle -------------------------------------------------------------------------------

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="memvoy-sender", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 1.0) -> None:
        """Stop the sender without flushing (flush and close arrive with #26)."""
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
        if self._transport is not None:
            self._transport.close()

    def status(self) -> dict[str, object]:
        with self._lock:
            queued, in_flight = len(self._queue), self._in_flight
        return {
            "producer_id": self.id,
            "queued": queued,
            "in_flight": in_flight,
            "dropped": self.dropped_total,
            "last_status": self.last_status,
            "last_error_class": self.last_error_class,
        }

    # ---- sender thread ---------------------------------------------------------------------------

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._step()
            except Exception as exc:  # noqa: BLE001 - SDK boundary: the sender thread must survive
                self.last_error_class = type(exc).__name__
                logger.warning("memvoy: sender error (%s)", type(exc).__name__)
                self._stop.wait(1.0)

    def _step(self) -> None:
        if self._retry:
            self._collect_dropped()  # keep caller-side drops merged during a long outage
            delay = self._next_attempt - time.monotonic()
            if delay > 0:
                self._stop.wait(delay)
                return
            self._send(self._retry.popleft())
            return
        self._wake.wait(self._flush_s)
        self._wake.clear()
        events = self._take()
        self._collect_dropped()
        idle = time.monotonic() - self._last_send >= self._heartbeat_s
        if events or idle or (self._dropped_ranges and self._attempt == 0):
            self._send(_Batch(events))

    def _take(self) -> list[tuple[int, bytes]]:
        with self._lock:
            n = min(len(self._queue), self._batch_events)
            self._in_flight += n
            taken = [self._queue.popleft() for _ in range(n)]
        out: list[tuple[int, bytes]] = []
        for seq, item in taken:
            if isinstance(item, bytes):
                out.append((seq, item))
                continue
            with self._lock:
                self._deferred_chars -= item.size
            try:
                item.finish(item.event)
                body = orjson.dumps(item.event)
                out.append((seq, b'{"seq":%d,' % seq + body[1:]))
            except Exception as exc:  # noqa: BLE001 - one bad event must not stop the sender
                logger.warning("memvoy: event dropped while finishing it (%s)", type(exc).__name__)
                with self._lock:
                    self._in_flight -= 1
                    self.dropped_total += 1
                self._add_dropped([seq])
        return out

    def _collect_dropped(self) -> None:
        with self._lock:
            ranges, self._caller_dropped = self._caller_dropped, []
        if ranges:
            self._dropped_ranges = _merge(self._dropped_ranges + ranges)

    def _add_dropped(self, seqs: list[int]) -> None:
        self._dropped_ranges = _merge(self._dropped_ranges + to_ranges(seqs))

    def _header(self) -> dict[str, object]:
        if self._producer_header is None:
            hasher = self._settings.hasher
            assert hasher is not None
            self._producer_header = {
                "id": self.id,
                "kind": "sdk",
                "agent": self._settings.agent or "unknown",
                "sdk": SDK_NAME,
                "host_hash": hasher.host(socket.gethostname()),
                "started_at": self._started_at,
                "max_buffer_events": self._capacity,
            }
        return self._producer_header

    def _body(self, batch: _Batch) -> bytes:
        with self._lock:
            highest = self._next_seq - 1
        seqs = [s for s, _ in batch.events]
        batch.reported = [list(r) for r in self._dropped_ranges[:MAX_DROPPED_RANGES]]
        envelope = {
            "schema_version": SCHEMA_VERSION,
            "producer": self._header(),
            "batch": {
                "seq_from": min(seqs) if seqs else highest,
                "seq_to": max(seqs) if seqs else highest,
                "highest_seq_assigned": highest,
                "dropped": batch.reported,
                "sent_at": _utc_now(self._clock),
                "priority": batch.priority,
            },
            "events": [],
        }
        head = orjson.dumps(envelope)
        assert head.endswith(b"[]}")
        return head[:-3] + b"[" + b",".join(e for _, e in batch.events) + b"]}"

    def _send(self, batch: _Batch) -> None:
        self._last_send = time.monotonic()
        if self._transport is None:
            self._transport = HttpTransport(self._settings)
        try:
            resp = self._transport.post(self._compressor.compress(self._body(batch)))
        except (OSError, http.client.HTTPException) as exc:
            self.last_status, self.last_error_class = None, type(exc).__name__
            self._retry_later(batch, None)
            return
        self.last_status = resp.status
        if resp.status == 202:
            self._acknowledged(batch)
        elif resp.status == 400 and error_code(resp.body) == "unsupported_schema_version":
            self._retry.appendleft(batch)
            self._next_attempt = time.monotonic() + self._schema_retry_s
            logger.warning("memvoy: collector does not accept schema version %d", SCHEMA_VERSION)
        elif resp.status == 400:
            self._discard(batch)
            self._attempt += 1  # dropped ranges then wait for the next batch or heartbeat (no hot loop)
            logger.warning("memvoy: collector rejected a batch of %d events", len(batch.events))
        elif resp.status == 413 and len(batch.events) > 1:
            mid = len(batch.events) // 2
            self._retry.appendleft(_Batch(batch.events[mid:], batch.priority))
            self._retry.appendleft(_Batch(batch.events[:mid], batch.priority))
            self._next_attempt = 0.0
        elif resp.status == 413:
            self._discard(batch)
            logger.warning("memvoy: dropped an event larger than the collector limit")
        else:
            self._retry_later(batch, parse_retry_after(resp.retry_after))

    def _acknowledged(self, batch: _Batch) -> None:
        with self._lock:
            self._in_flight -= len(batch.events)
        if batch.reported:
            self._dropped_ranges = subtract(self._dropped_ranges, batch.reported)
        if self._attempt:
            logger.info("memvoy: collector reachable again")
        self._attempt = 0

    def _discard(self, batch: _Batch) -> None:
        with self._lock:
            self._in_flight -= len(batch.events)
            self.dropped_total += len(batch.events)
        self._add_dropped([s for s, _ in batch.events])

    def _retry_later(self, batch: _Batch, retry_after: float | None) -> None:
        if self._attempt == 0:
            logger.warning(
                "memvoy: send failed (status %s, %s); retrying with backoff",
                self.last_status,
                self.last_error_class if self.last_status is None else "-",
            )
        self._retry.appendleft(batch)
        self._next_attempt = time.monotonic() + backoff_delay(
            self._attempt, retry_after, self._rng, self._backoff_base_s
        )
        self._attempt += 1


def subtract(ranges: list[list[int]], acked: list[list[int]]) -> list[list[int]]:
    """Seq ranges minus acknowledged ranges, interval-wise (ranges may have merged since sending)."""
    out: list[list[int]] = []
    for a, b in ranges:
        pieces = [[a, b]]
        for x, y in acked:
            nxt: list[list[int]] = []
            for p, q in pieces:
                if y < p or x > q:
                    nxt.append([p, q])
                    continue
                if p < x:
                    nxt.append([p, x - 1])
                if y < q:
                    nxt.append([y + 1, q])
            pieces = nxt
        out.extend(pieces)
    return out


def _merge(ranges: list[list[int]]) -> list[list[int]]:
    out: list[list[int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


_create_lock = threading.Lock()
_producer: Producer | None = None


def current() -> Producer | None:
    """The process producer if one was created, without creating it."""
    return _producer


def get(settings: Settings) -> Producer | None:
    """The process producer, created and started on the first captured event (design 9.2)."""
    global _producer
    p = _producer
    if p is not None or not settings.enabled:
        return p
    with _create_lock:
        if _producer is None:
            p = Producer(settings)
            p.start()
            _producer = p
        return _producer
