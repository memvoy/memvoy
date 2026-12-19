"""Bounded event queue and background sender (design 9.8, 9.10; collector responses 8.1).

Caller thread: serialize the event (orjson), assign its `seq` and append it to a bounded deque; when the
buffer is full the seq is recorded as dropped. Nothing else happens on the caller's thread (P5).

Sender thread (daemon): takes up to `batch_events` events or waits up to `flush_ms`, wraps them in the
batch envelope (5.1), compresses with zstd and POSTs to /v1/ingest. Responses:
  202       acknowledged: forget the events and the dropped ranges this batch reported
  400       never discarded (a mistake shows as lag, not loss); `last_reject` names the code. A code
            one event can cause (EVENT_CODES) gets one retry with capabilities fetched again; then the
            refused event (the reply's `event_seq`, else found by halving the batch, after an empty
            batch showed the producer itself is accepted) is held and the rest of the batch moves on.
            Any other 400 refuses every batch alike: the batch goes to the spill file and is retried
            with backoff (hourly for `unsupported_schema_version`)
  413       split the batch in two and resend; a single event that is still too large is dropped
  401, 403, 429, 503, other statuses, network errors: write the batch to the spill file and back off
            with full jitter, honouring Retry-After; while backing off, the queue goes to the spill
            file. 403 `agent_unverified` (a multi-name agent token, refused unless the operator allows
            unverified agents) gets its own warning
A spill file that is full or unwritable drops the events and reports their seqs in `batch.dropped`.

Held events (`status()["held"]`): kept in a held file per producer (`<producer_id>.held.<ulid>.spill`,
the spill format) and retried hourly, after the capabilities are fetched again. Newly held events are
appended to the file at any time; those its round finds refused again go to the file's next version,
which replaces it when the round ends (with what was appended meanwhile, one copy per seq), so a crash
at any point leaves a complete file. Memory stays flat: frames are streamed, seqs kept as ranges. At
exit a round in progress is finished only if little is left (EXIT_REWRITE_BYTES), else the file is
left complete and touched. A held file left by a dead process is adopted once it is an hour old and
stays held (retried in the next round, not at the replay rate).
While anything is held, flush() is False and close(final_seq) is not sent. Isolating refused events
has a budget per batch: once both halves of a split are refused, or a quarter of the batch (at most
ISOLATE_MAX events) is held, the refused rest is held whole (kept, not dropped) instead of being
searched one by one.

Capabilities (`_capabilities`): before its first send, after a 400 (unless fetched in the last minute)
and hourly, the sender asks the collector which body fields it accepts. Optional fields it lacks are
left out of what is sent (logged once per field); an event whose kind or required field it lacks is
held (error logged once) instead of being sent to a certain 400, and the rest of the batch is sent. A
collector without the endpoint (404) gets events unchanged.
When the collector is healthy and the live queue is empty, the spill is replayed at <= 200 events/s with
priority `spill`, then orphan spill files of dead processes are uploaded under their own producer id
(scanned every 5 minutes). An empty batch (heartbeat) goes out when nothing was sent for `heartbeat_s`.

Several agent files (DECISIONS 2026-12-16 Identity Q3): one producer per file in use, each with its own
token, hash key, sender thread and spill files, made on the first event of its agent (`get`). Exit,
SIGTERM and `memvoy.flush()` cover all of them within one budget; status by agent: `status()`. Events
not captured because their agent has no file and there is no default: `batch.unrouted` on every SDK
batch (the process's cumulative count; see `count_unrouted`).

Fork, exit and serverless (design 9.8): a forked child drops every inherited producer and makes its own
on its first event (new producer id, empty queue, new sender thread); the parent keeps its events. At exit
the queue is sent for up to MEMVOY_SHUTDOWN_MS, the rest goes to the spill file, and `close(final_seq)`
is sent only when nothing is left unsent. `flush()` sends the queue now and waits until every event is
accepted. A wall-clock jump of more than 30 s between two sender steps (a frozen Lambda) restarts the
connection and sends a heartbeat at once.
"""

from __future__ import annotations

import atexit
import encodings.idna  # noqa: F401 - see below
import http.client
import json
import logging
import os
import random
import re
import signal
import socket
import ssl
import sys
import threading
import time
import types
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

import orjson
import zstandard

from . import _access, _capabilities, _config, _context, _schema_fields, _text
from ._config import Settings
from ._errors import InvalidEventError, RequestDeadlineError, SpillCorruptError, SpillFullError
from ._spill import MB, SeqSet, SpillFile, destination, encode_frame, ensure_dir, find_orphan
from ._ulid import new_ulid
from ._version import SDK_NAME

logger = logging.getLogger(__name__)

# encodings.idna above: socket.getaddrinfo imports it on the first connect to a host name. Imported
# there, on the sender thread, a fork in the middle leaves the child with that module's import lock held
# by a thread that does not exist in it, and the child's own sender then hangs at its first connect.
# It is the only module the sender path imports lazily (checked for http, https, spill and replay).

SCHEMA_VERSION = _schema_fields.SCHEMA_VERSION  # what events are built for; sent as v1 when needed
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
REPLAY_EVENTS_PER_S = 200.0
ORPHAN_SCAN_S = 300.0
FREEZE_S = 30.0  # a wall-clock jump this much longer than one sender step: the process was frozen
_SDK_LABEL = re.compile(r"[A-Za-z0-9_.-]{1,64}/[0-9A-Za-z.+-]{1,64}")  # batch.json producer.sdk
# The collector's 400 codes reported in `last_reject` (memvoy-platform go/internal/collector and
# tokens.Classify; unsupported_schema_version is not one); anything else is "unknown". Every 400 is kept
# and retried.
EVENT_CODES = frozenset({"agent_not_allowed", "invalid_json", "kind_not_allowed", "schema_invalid"})
HELD_RETRY_S = 3600.0
ISOLATE_MAX = 8  # refused events of one batch held one by one; then the refused rest is held whole
EXIT_REWRITE_BYTES = 1 * MB  # at exit, a held file's unfinished round is completed only below this
ADOPT_COUNT_BYTES = 1 * MB  # an adopted held file larger than this is counted by its first round
CAPS_FRESH_S = 60.0  # a 400 within this long of a capabilities fetch is not retried for a new one
_ETAG = re.compile(r"[\x20-\x7e]{1,256}")  # echoed in If-None-Match: never CR/LF or non-ASCII
REJECT_CODES = frozenset(
    {
        "agent_not_allowed",
        "invalid_body",
        "invalid_json",
        "kind_not_allowed",
        "producer_kind_mismatch",
        "producer_token_mismatch",
        "schema_invalid",
        "unsupported_encoding",
    }
)
SPILL_GRACE_S = 2.0  # at exit, after the send budget: time left to write the rest to the spill file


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
    code = _error_doc(body).get("error")
    return code if isinstance(code, str) else None


def event_seq(body: bytes, seqs: list[int]) -> int | None:
    """The refused event a collector error body names (`event_seq`), if it is one of `seqs`."""
    seq = _error_doc(body).get("event_seq")
    return seq if type(seq) is int and seq in seqs else None


def _error_doc(body: bytes) -> dict[str, object]:

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        d = dict(pairs)
        if len(d) != len(pairs):
            raise ValueError("duplicate key")
        return d

    try:
        doc = json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicates)
    except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
        return {}
    return doc if isinstance(doc, dict) else {}


@dataclass
class Response:
    status: int
    retry_after: str | None = None
    body: bytes = b""
    etag: str | None = None


class HttpTransport:
    """One keep-alive connection to the collector, used only by the sender thread."""

    def __init__(
        self, settings: Settings, deadline_s: float = REQUEST_DEADLINE_S, user_agent: str = SDK_NAME
    ) -> None:
        """Cheap: parses the endpoint only. The TLS context (which reads CA files) is built on the
        first connect, on the sender thread (P5)."""
        assert settings.endpoint is not None and settings.token is not None
        parts = urlsplit(settings.endpoint)
        self._https = parts.scheme == "https"
        self._host = parts.hostname or ""
        self._port = parts.port
        self._base = parts.path.rstrip("/")
        self._path = self._base + "/v1/ingest"
        self._get_headers = {"Authorization": "Bearer " + settings.token, "User-Agent": user_agent}
        self._headers = {**self._get_headers, "Content-Type": CONTENT_TYPE, "Content-Encoding": "zstd"}
        self._tls_ca = settings.tls_ca
        self._tls_ca_pem = settings.tls_ca_pem
        self._ssl: ssl.SSLContext | None = None
        self._deadline_s = deadline_s
        self._conn: http.client.HTTPConnection | None = None
        self._expire: Callable[[], None] | None = None  # the running request's watchdog action

    def _connect(self, timeout: float) -> http.client.HTTPConnection:
        conn: http.client.HTTPConnection
        if self._https:
            if self._ssl is None:
                self._ssl = ssl.create_default_context(cafile=self._tls_ca, cadata=self._tls_ca_pem)
            conn = http.client.HTTPSConnection(self._host, self._port, timeout=timeout, context=self._ssl)
        else:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=timeout)
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(IO_TIMEOUT_S)
        return conn

    def post(self, body: bytes, until: float | None = None) -> Response:
        """One request under a whole-request deadline (5 s, or sooner if `until`, a time.monotonic()
        value, comes first): a watchdog timer shuts the socket down when it expires, and the request
        then fails with RequestDeadlineError (a TimeoutError)."""
        return self._request("POST", self._path, body, self._headers, until, MAX_RESPONSE_BYTES)

    def get(
        self,
        path: str,
        until: float | None = None,
        etag: str | None = None,
        extra: dict[str, str] | None = None,
        max_bytes: int = _capabilities.MAX_BYTES,
    ) -> Response:
        """GET `path` under the endpoint's base path, like `post` (the collector's capabilities, the
        access rules); `etag` goes in If-None-Match, `extra` are more headers. At most `max_bytes` of the
        body are read (a longer one closes the connection)."""
        headers = {**self._get_headers, **(extra or {})}
        if etag is not None:
            headers["If-None-Match"] = etag
        return self._request("GET", self._base + path, None, headers, until, max_bytes)

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None,
        headers: dict[str, str],
        until: float | None,
        max_bytes: int,
    ) -> Response:
        deadline_s = self._deadline_s
        if until is not None:
            deadline_s = max(0.0, min(deadline_s, until - time.monotonic()))
        expired = threading.Event()
        used: list[http.client.HTTPConnection] = []  # this request's connection, never a later one

        def expire() -> None:
            expired.set()
            sock = used[0].sock if used else None
            if sock is not None:
                with suppress(OSError):  # already closed by the sender thread
                    sock.shutdown(socket.SHUT_RDWR)

        timer = threading.Timer(deadline_s, expire)
        timer.daemon = True
        self._expire = expire
        timer.start()
        try:
            if self._conn is None:
                self._conn = self._connect(max(0.001, min(CONNECT_TIMEOUT_S, deadline_s)))
            used.append(self._conn)
            if expired.is_set():
                raise RequestDeadlineError("request deadline exceeded")
            self._conn.request(method, path, body=body, headers=headers)
            resp = self._conn.getresponse()
            data = resp.read(max_bytes)
            if expired.is_set():
                # The watchdog shut the socket: http.client may have taken EOF as the end of the
                # headers or body, so a 202 or a 400 code read now could be a truncated reply.
                raise RequestDeadlineError("request deadline exceeded")
            result = Response(resp.status, resp.getheader("Retry-After"), data, resp.getheader("ETag"))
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
            self._expire = None
            if expired.is_set():
                self.close()  # the watchdog fired after the last check: the socket is shut down

    def abort(self) -> None:
        """From another thread: end the running request now, as if its deadline had passed."""
        expire = self._expire
        if expire is not None:
            expire()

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
    counted: bool = True  # its events count in `_in_flight` (taken from the queue, not yet spilled)
    source: SpillFile | None = None  # replayed from this file; delivered up to `end`
    end: int = 0
    orphan_dropped: list[list[int]] | None = None  # a dead producer's file: the drops it recorded
    part_of: _Part | None = None  # a piece of a replay batch split (413, or to hold a refused event)
    close: bool = False  # carries close(final_seq): nothing is left unsent
    retried: bool = False  # refused once (400 EVENT_CODES) and resent with fresh capabilities
    isolating: bool = False  # an empty batch was accepted: a 400 without event_seq means one event
    iso: _Iso | None = None  # the isolation this batch is a piece of (shared by all its pieces)
    pair: list[bool] | None = None  # shared by the two halves of a split: [a half was refused]
    count_only: bool = False  # nothing assigned yet: only `batch.unrouted`, no seq fields (memvoy#141)


@dataclass(eq=False)
class _Iso:
    """Budget of one refused batch's isolation (all its pieces): past it the rest is held whole."""

    total: int
    held: int = 0


@dataclass(eq=False)
class _Part:
    """The pieces of a replay batch split by 413 or around a refused event. The file moves past the
    whole batch only once every piece is delivered, held or deliberately discarded; a piece that fails
    retryably leaves the frames in the file to be read again (a resent piece is a duplicate, which the
    collector ignores; a held one is held twice)."""

    whole: _Batch
    left: int
    delivered: bool = True


class Producer:
    """One per agent file in use (else one) per process for the SDK (a forked child gets its own, #26),
    one per connector instance in the data plane (`memvoy_connectors.Emitter`). Thread-safe `capture`;
    one sender thread."""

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
        held_retry_s: float = HELD_RETRY_S,
        kind: str = "sdk",
        sdk: str = SDK_NAME,
    ) -> None:
        """`kind` and `sdk` go in the batch `producer` header: a connector instance is its own producer
        (design 10.1) with kind "connector" and no agent."""
        assert settings.enabled and settings.hasher is not None
        if kind not in ("sdk", "connector") or not _SDK_LABEL.fullmatch(sdk):
            raise ValueError("bad producer kind or sdk label")
        self.id = new_ulid()
        self.kind = kind
        self._sdk = sdk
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
        self._held_retry_s = held_retry_s
        self._compressor = zstandard.ZstdCompressor(level=3)
        if not _text.NATIVE_CASEFOLD:
            _text.casefold_table()  # loaded here, not lazily on the sender thread (fork: see encodings.idna)
        self._started_at = _utc_now(clock)
        self._producer_header: dict[str, object] | None = None  # built on the sender thread
        # Shared with caller threads; guarded by _lock (held for a few hundred ns, never during I/O).
        self._lock = threading.Lock()
        self._queue: deque[tuple[int, bytes | _Pending]] = deque()
        self._deferred_chars = 0
        self._next_seq = 0
        self._in_flight = 0  # events taken by the sender and not yet acknowledged or discarded
        self._caller_dropped: list[list[int]] = []  # ranges, so a long outage costs O(1) memory
        self._closing = False  # shutdown began: capture is off, the sender drains and stops
        self._hurry = 0  # flush() callers waiting: send what is queued without waiting flush_ms
        self._clean = True  # sender's view after its last step: nothing unsent or unacknowledged
        self._done = threading.Condition(self._lock)  # notified after every sender step
        self._deadline = 0.0  # time.monotonic() when the exit send budget ends
        # Held while a spill fd is opened or closed and (un)assigned, and across fork: a forked child
        # then sees every spill fd of this producer in `_spill`/`_orphan` and can close it.
        self._fd_lock = threading.Lock()
        # Sender-thread state.
        self._retry: deque[_Batch] = deque()
        self._dropped_ranges: list[list[int]] = []  # known drops not yet acknowledged by a 202
        self._attempt = 0
        self._next_attempt = 0.0
        self._last_send = time.monotonic()
        self._last_tick = clock()  # wall clock at the previous sender step (freeze detection)
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._spill: SpillFile | None = None  # own spill file, created at the first spill
        self._spill_failing = False
        self._orphan: SpillFile | None = None  # adopted file of a dead process, being uploaded
        self._next_replay = 0.0
        self._next_scan = 0.0
        self._scans = 0  # orphan scans done; with _scan_found, tells replay_orphans() when none is left
        self._scan_found = False
        self._probe = False  # a retryable failure happened: try again once the backoff ends
        self._report_due = False  # send a batch now: the first unrouted event of the process
        self.dropped_total = 0
        self.last_status: int | None = None
        self.last_error_class: str | None = None
        self.last_reject: str | None = None  # collector error code of the last refused (400) batch
        self.unsupported: str | None = None  # what the collector lacks, while events are held for it
        self.held_code: str | None = None  # why the last event was held (a 400 code or "unsupported")
        self._held: dict[str, SpillFile] = {}  # path -> held file (own or adopted); changed under _fd_lock
        self._held_due = 0.0  # time.monotonic() of the next retry round
        self._held_round = False
        self._held_logged: set[str] = set()
        self._omitter = _capabilities.Omitter()
        # Until the collector says it accepts v2 (capabilities), batches go out as v1 (`choose`).
        self._schema_version = 1
        self._omitter.plan = _capabilities.V1
        # F2 access rules (an agent's producer): the last document on disk now, fetched every 60 s.
        self.access: _access.State | None = None
        self._rules_due = 0.0  # time.monotonic() of the next rules fetch
        if kind == "sdk" and settings.token is not None:
            path = os.path.join(settings.spill_dir, f"access-{destination(settings.token)}.json")
            self.access = _access.State(path, settings.hasher.kid, settings.access_enforce, clock)
        self._caps_due = 0.0  # time.monotonic() of the next capabilities fetch (0: before the next send)
        self._caps_at = -CAPS_FRESH_S  # time.monotonic() of the last fetch that got an answer
        self._caps_logged: set[str] = set()
        self._caps_etag: str | None = None  # of the last 200, sent as If-None-Match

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
            if self._closing:
                return  # after shutdown nothing gets a seq: close(final_seq) stays true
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
        """Stop the sender without flushing (tests). An own spill file that still holds events is
        unlocked and left for the next process; an empty one is deleted."""
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
            if self._thread.is_alive():
                return
        self._close_files()

    def wait_for_room(self, timeout: float) -> bool:
        """Block until the queue has room for one more event (connectors, which may wait; the SDK
        hot path never calls this). False after `timeout` s without room."""
        with self._done:
            return self._done.wait_for(
                lambda: self._closing or len(self._queue) + self._in_flight < self._capacity,
                max(0.0, timeout),
            )

    def flush(self, timeout: float = 0.5) -> bool:
        """Send what is queued now and wait up to `timeout` s. True when every event captured so far
        is accepted by the collector (or reported dropped, and that report accepted)."""
        return _flush([self], timeout)

    def replay_orphans(self, timeout: float) -> bool:
        """Look for orphan spill files at once and replay them (at the usual replay rate) for up to
        `timeout` s: `memvoy-hook flush`. True when a scan after the call found none left."""
        end = time.monotonic() + max(0.0, timeout)
        scans = self._scans
        with self._lock:
            self._hurry += 1
        self._next_scan = 0.0
        try:
            while True:
                if self._scans > scans and not self._scan_found and self._orphan is None:
                    return True
                if time.monotonic() >= end or self._thread is None or not self._thread.is_alive():
                    return False
                self._wake.set()
                time.sleep(0.02)
        finally:
            with self._lock:
                self._hurry -= 1

    def shutdown(self, timeout: float | None = None) -> None:
        """Stop capture; send the queue for up to `timeout` s (default MEMVOY_SHUTDOWN_MS), write the
        rest to the spill file, and send close(final_seq) if nothing is left unsent. Idempotent."""
        _shutdown([self], timeout)

    def _all_accepted(self) -> bool:
        # Called with _lock held. `_clean` is the sender's view after its last step; the rest is
        # what callers may have added since.
        return self._clean and not self._queue and not self._in_flight and not self._caller_dropped

    def _close_files(self) -> None:
        if self._transport is not None:
            self._transport.close()
        with self._fd_lock:
            if self._spill is not None:
                self._spill.close(unlink=not self._spill.pending)
                self._spill = None
            if self._orphan is not None:
                self._orphan.close(unlink=False)
                self._orphan = None
            for f in self._held.values():
                if f.next is not None or f.offset > f.header_len:  # a round in progress
                    if f.size - f.offset <= EXIT_REWRITE_BYTES:
                        self._compact(f)  # the next process starts where this one stopped
                    if f.next is not None or f.offset > f.header_len:  # left unfinished: the file is
                        f.abort_rewrite()  # complete; touched, so it waits an hour before the next try
                        with suppress(OSError):
                            os.utime(f.path)
                f.close(unlink=not f.pending and f.next is None and not f.rejected)  # else for the next
            self._held.clear()

    def _forget_in_child(self) -> None:
        """In a forked child: let go of this (the parent's) producer, which the caller keeps referenced
        for good. Only raw fds are closed: the spill files without unlocking or unlinking (the flock
        belongs to the open file, which the parent still uses), the socket after detaching it from its
        object. No http.client or io object is touched: the parent's sender thread, which does not
        exist here, may have held one's lock at the fork (a buffered read), and taking it would hang."""
        self._closing = True
        for f in (self._spill, self._orphan, *self._held.values()):
            if f is not None:
                with suppress(OSError):
                    os.close(f.fd)
                if f.next is not None:
                    with suppress(OSError):
                        os.close(f.next.fd)
        conn = self._transport._conn if self._transport is not None else None
        sock = conn.sock if conn is not None else None
        if isinstance(sock, socket.socket):
            with suppress(OSError):
                os.close(socket.socket.detach(sock))  # no shutdown, no TLS alert: the parent's connection
        # Not covered: a socket the parent's sender was still connecting at the fork (not yet in
        # `_conn`) stays open in the child. It holds no lock; the parent's connection merely stays
        # open until the child exits. Holding a lock across connect would stall fork() up to 2 s.

    def status(self) -> dict[str, object]:
        """Counters for operators. `held` counts this process's held events plus those of held files
        adopted from dead processes; an adopted file over ADOPT_COUNT_BYTES counts as 0 until its first
        retry round ends (it is counted while it is read, not at adoption)."""
        with self._lock:
            queued, in_flight = len(self._queue), self._in_flight
        return {
            "producer_id": self.id,
            "queued": queued,
            "in_flight": in_flight,
            "dropped": self.dropped_total,
            "spill_bytes": spill.spilled_bytes if (spill := self._spill) is not None else 0,
            "last_status": self.last_status,
            "last_error_class": self.last_error_class,
            "last_reject": self.last_reject,
            "unsupported": self.unsupported,
            "held": sum(f.count for f in self._held.values()),  # own and adopted held files
            "held_code": self.held_code,
            **({"access": self.access.status()} if self.access is not None else {}),
        }

    # ---- sender thread ---------------------------------------------------------------------------

    def _run(self) -> None:
        while not self._closing and not self._stop.is_set():
            try:
                self._step()
            except Exception as exc:  # noqa: BLE001 - SDK boundary: the sender thread must survive
                self.last_error_class = type(exc).__name__
                logger.warning("memvoy: sender error (%s)", type(exc).__name__)
                self._stop.wait(1.0)
            self._publish()
        if self._closing:
            try:
                self._drain()
            except Exception as exc:  # noqa: BLE001 - SDK boundary
                self.last_error_class = type(exc).__name__
                logger.warning("memvoy: error while flushing at exit (%s)", type(exc).__name__)
            finally:
                self._publish()  # before the files close: a spill file still holding events is unsent
                self._close_files()

    def _publish(self) -> None:
        """Tell flush() whether anything is unsent or unacknowledged."""
        clean = not self._retry and not self._dropped_ranges
        clean = clean and not (self._spill is not None and self._spill.pending)
        held = self._held_target(self.id)  # an adopted file is a dead process's, shown in status()
        clean = clean and not (held is not None and (held.pending or held.next is not None))
        with self._lock:
            self._clean = clean
            self._done.notify_all()

    def _fetch_rules(self) -> None:
        """GET the access rules (sender thread) at start and every 60 s, with ETag/304 and the kinds this
        SDK enforces. A failure keeps the last document; nothing here holds back the event stream."""
        access = self.access
        assert access is not None
        now = time.monotonic()
        self._rules_due = now + _access.REFRESH_S
        if self._transport is None:
            self._transport = HttpTransport(self._settings, user_agent=self._sdk)
        kinds = {_access.KINDS_HEADER: ",".join(_access.ENFORCED_KINDS)}
        try:
            resp = self._transport.get(_access.PATH, None, access.etag, kinds, _access.MAX_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            self._log_once(
                "rules_net", "memvoy: access rules not fetched (%s); keeping the last", type(exc).__name__
            )
            return
        if resp.status == 304:
            access.confirm()
        elif resp.status == 200 and len(resp.body) <= _access.MAX_BYTES:
            etag = resp.etag if resp.etag is not None and _ETAG.fullmatch(resp.etag) else None
            with suppress(OSError):
                ensure_dir(self._settings.spill_dir)
            access.accept(resp.body, etag)
        elif resp.status == 200:
            self._log_once("rules_size", "memvoy: access rules over 8 MiB refused; keeping the last rules")
        else:
            retry = parse_retry_after(resp.retry_after) if resp.status in (429, 503) else None
            if retry is not None:
                self._rules_due = now + min(retry, _capabilities.REFRESH_S)
            self._log_once(
                f"rules_{resp.status}",
                "memvoy: access rules unavailable (status %d); keeping the last rules",
                resp.status,
            )

    def _step(self) -> None:
        if self.access is not None and time.monotonic() >= self._rules_due:
            self._fetch_rules()
        now_wall = self._clock()
        if now_wall - self._last_tick > FREEZE_S + self._flush_s:
            self._last_tick = now_wall
            logger.info("memvoy: process was frozen; reconnecting")
            if self._transport is not None:
                self._transport.close()  # the collector has long dropped the idle connection
            self._heartbeat()  # at once (design 9.8 serverless)
            return
        self._last_tick = now_wall
        if self._retry and time.monotonic() >= self._next_attempt:
            self._send(self._retry.popleft())  # halves of a 413
            return
        if not self._hurry or self._queue_empty():
            self._wake.wait(self._flush_s)
        self._wake.clear()
        if self._closing:
            return
        events = self._take()
        self._collect_dropped()
        now = time.monotonic()
        if now < self._next_attempt:  # backing off: what accumulates goes to the spill file
            while self._retry:
                self._spill_batch(self._retry.popleft())
            if events:
                self._spill_batch(_Batch(events))
            return
        if events:
            self._send(_Batch(events))
            now = time.monotonic()
            if now >= self._next_attempt and not self._retry and self._queue_empty():
                self._replay(now)  # replay shares the line with steady live traffic (design 8.6)
        elif not self._replay(now):
            idle = now - self._last_send >= self._heartbeat_s or self._report_due
            if idle or (self._dropped_ranges and (self._attempt == 0 or self._probe or self._hurry)):
                self._heartbeat()

    def _drain(self) -> None:
        """At exit: send the queue until the budget ends, then spill the rest. close(final_seq) goes
        out only when nothing is unsent: queue, 413 halves and own spill file empty."""
        deadline = self._deadline
        while True:
            self._collect_dropped()
            if self._retry:
                batch = self._retry.popleft()
            else:
                events = self._take(deadline)
                if not events:  # empty, or every event taken was dropped
                    if self._queue_empty():
                        break
                    continue
                batch = _Batch(events)
            now = time.monotonic()
            if self._next_attempt <= now < deadline:
                self._send(batch, deadline)
            else:
                self._spill_batch(batch)  # a replayed half stays in its file
        self._collect_dropped()
        with self._lock:
            final_seq = self._next_seq - 1
        unsent = self._spill is not None and self._spill.pending
        held = self._held_target(self.id)
        unsent = unsent or (held is not None and (held.pending or held.next is not None))  # not final gaps
        now = time.monotonic()
        if final_seq >= 0 and not unsent and len(self._dropped_ranges) <= MAX_DROPPED_RANGES:
            if self._next_attempt <= now < deadline:
                self._send(_Batch([], close=True), deadline)  # also reports the drops not yet acked
        elif final_seq < 0 and self.kind == "sdk" and unrouted_total > 0 and now < deadline:
            self._send(_Batch([], count_only=True), deadline)  # the final count: nothing to close
        if self._dropped_ranges:
            # Drops no accepted batch carried: a drops-only frame keeps them for the next process,
            # which reports them under this producer id (else they would be holes with no reason).
            self._append_frame([])

    def _replay(self, now: float) -> bool:
        """Send the next chunk of the own spill file, else of an orphan file. False if none is due."""
        if now < self._next_replay:
            return False
        own = self._spill
        source = own if own is not None and own.pending else self._next_held(now) or self._next_orphan(now)
        if source is None:
            return False
        if source is not own and not source.pending:  # all read: only its rejected ranges are left
            self._next_replay = now + 1.0 / REPLAY_EVENTS_PER_S
            self._send(_Batch([], "spill", counted=False, source=source, end=source.size, orphan_dropped=[]))
            return True
        try:
            chunk = source.read(1 if source.held else self._batch_events)  # held: one frame, in the round
        except (OSError, SpillCorruptError) as exc:
            logger.warning("memvoy: unreadable spill file skipped (%s)", type(exc).__name__)
            chunk = None
        if chunk is None:  # torn tail or bad frame length: what is left cannot be attributed to seqs
            self._finished(source, source.size)
            return False
        if source.held:  # a seq already delivered or kept in this round is a copy: skipped
            fresh = [(s, e) for s, e in chunk.events if s not in source.seen]
            if not fresh and chunk.events:
                self._finished(source, chunk.end)
                return False
            chunk.events = fresh
        if not chunk.events and (chunk.highest < 0 or source is own):
            if chunk.highest < 0:  # only damaged frames, skipped
                logger.warning("memvoy: damaged spill frame skipped")
            self._finished(source, chunk.end)  # (own drops-only frame: those drops are in memory)
            return False
        if not chunk.events:  # a dead producer's drops-only frame (written at exit): report them
            source.highest = max(source.highest, chunk.highest)
            self._next_replay = now + 1.0 / REPLAY_EVENTS_PER_S
            batch = _Batch(
                [], "spill", counted=False, source=source, end=chunk.end, orphan_dropped=chunk.dropped
            )
            self._send(batch)
            return True
        orphan_dropped = None
        if source is not own and source.producer.get("id") != self.id:  # (own held file: own identity)
            source.highest = max(source.highest, chunk.highest)
            orphan_dropped = chunk.dropped
        self._next_replay = now + len(chunk.events) / REPLAY_EVENTS_PER_S
        batch = _Batch(chunk.events, "spill", counted=False, source=source, end=chunk.end)
        batch.orphan_dropped = orphan_dropped
        batch.retried = source.held  # the round began with fresh capabilities
        self._send(batch)
        return True

    def _next_orphan(self, now: float) -> SpillFile | None:
        if self._orphan is None and now >= self._next_scan:
            self._next_scan = now + ORPHAN_SCAN_S
            try:
                own = None if self._spill is None else self._spill.path
                with self._fd_lock:
                    found = find_orphan(
                        self._settings.spill_dir, own, self._destination(), self._held_retry_s, _siblings()
                    )
                    if found is not None and found.held:
                        # A dead process's held file, untouched for an hour: retried in a round now.
                        found.round_end = found.size
                        try:
                            found.remove_stale_rewrites()
                            found.count = found.unique_events(ADOPT_COUNT_BYTES) or 0
                        except OSError:
                            found.count = 0
                        self._held[found.path] = found
                        if not self._held_round:
                            self._held_due = 0.0
                        self._next_scan = 0.0  # and look for more at once
                    else:
                        self._orphan = found
            except OSError as exc:
                logger.warning("memvoy: orphan spill scan failed (%s)", type(exc).__name__)
                found = None
            self._scan_found = found is not None
            self._scans += 1
            if self._orphan is not None and not self._orphan.pending:
                self._finished(self._orphan, self._orphan.size)
        return self._orphan

    def _next_held(self, now: float) -> SpillFile | None:
        """A held file with frames due in the current retry round. A round starts every
        `held_retry_s`, with capabilities fetched again, and covers the frames held by then once."""
        if not self._held:
            self._held_round = False
            return None
        if not self._held_round:
            if now < self._held_due:
                return None
            self._held_round = True
            self._caps_due = 0.0
            for f in self._held.values():
                f.round_end, f.seen = f.size, SeqSet()
        for f in self._held.values():
            if f.offset < f.round_end or (not f.pending and f.rejected):
                return f
        with self._fd_lock:
            for f in list(self._held.values()):
                if f.next is not None or f.offset > f.header_len:  # it settled something this round
                    self._compact(f)
                if not f.pending and f.next is None and not f.rejected:  # everything delivered
                    f.close(unlink=True)
                    del self._held[f.path]
        self._held_round = False
        self._held_due = now + self._held_retry_s
        return None

    def _compact(self, f: SpillFile) -> None:
        """End of a round for `f` (called with _fd_lock held): its next version, what is still refused
        plus what was held since, replaces it. If that fails the file is as it was: read again from its
        start next round (what this round delivered is resent; the collector ignores duplicates)."""
        try:
            f.finish_rewrite(self._settings.spill_dir, self._compressor)
        except OSError as exc:
            logger.warning("memvoy: held file rewrite failed (%s)", type(exc).__name__)
            self._restart_held(f)

    def _restart_held(self, f: SpillFile) -> None:
        f.abort_rewrite()
        f.offset = f.round_end = f.header_len
        f.seen = SeqSet()

    def _held_target(self, pid: str) -> SpillFile | None:
        return next((f for f in self._held.values() if f.producer.get("id") == pid), None)

    def _finished(self, source: SpillFile, end: int) -> None:
        """Frames of `source` up to `end` are delivered or deliberately discarded."""
        source.advance(end)
        if source.pending:
            return
        if source is self._orphan:
            if source.rejected:
                return  # reported in one more (empty) batch first
            with self._fd_lock:
                source.close(unlink=True)
                self._orphan = None
            self._next_scan = 0.0  # look for the next orphan at once
        elif source is self._spill:
            try:
                source.reset()
            except OSError as exc:
                logger.warning("memvoy: spill truncate failed (%s)", type(exc).__name__)
        elif source.held and not source.rejected and source.next is None:
            with self._fd_lock:
                source.close(unlink=True)
                self._held.pop(source.path, None)

    def _spill_batch(self, batch: _Batch) -> None:
        """Move a live batch from memory to the spill file; drop it (exact seqs) if that fails. The
        events leave `_in_flight` only once written: status() never shows them nowhere."""
        if batch.source is not None:  # still in its file: read again later
            self._uncount(batch)
            self._settled(batch, False)
            return
        if batch.events and not self._append_frame(batch.events):
            with self._lock:
                self.dropped_total += len(batch.events)
            self._add_dropped([s for s, _ in batch.events])
        self._uncount(batch)

    def _uncount(self, batch: _Batch) -> None:
        if batch.counted:
            with self._lock:
                self._in_flight -= len(batch.events)
            batch.counted = False

    def _append_frame(self, events: list[tuple[int, bytes]]) -> bool:
        """One spill frame: the events plus every drop not yet acknowledged. False if it failed."""
        try:
            if self._spill is None:
                header, dest = self._header(), self._destination()
                with self._fd_lock:
                    self._spill = SpillFile.create(self._settings.spill_dir, header, dest)
            with self._lock:
                highest = self._next_seq - 1
            frame = encode_frame(self._compressor, events, highest, self._dropped_ranges)
            max_bytes = self._settings.spill_max_mb * MB
            self._spill.append(frame, max_bytes, self._settings.spill_dir)
            self._spill_failing = False
            return True
        except (OSError, SpillFullError) as exc:
            if not self._spill_failing:
                logger.warning("memvoy: spill failed (%s); dropping events", type(exc).__name__)
                self._spill_failing = True
            return False

    def _settled(self, batch: _Batch, delivered: bool) -> None:
        """A batch is done with: delivered or deliberately discarded (True), or left for a retry
        (False). For a replay batch the file moves past it once it and all its 413 siblings are done."""
        while batch.part_of is not None:
            part = batch.part_of
            part.left -= 1
            part.delivered = part.delivered and delivered
            if part.left:
                return
            batch, delivered = part.whole, part.delivered
        if delivered and batch.source is not None:
            self._finished(batch.source, batch.end)

    def _queue_empty(self) -> bool:
        with self._lock:
            return not self._queue

    def _take(self, until: float | None = None) -> list[tuple[int, bytes]]:
        """Up to batch_events queued events, deferred ones finished here; past `until` (the exit
        deadline) a deferred event is dropped instead, so exit time stays bounded."""
        with self._lock:
            n = min(len(self._queue), self._batch_events)
            self._in_flight += n
            if n:
                self._clean = False
            taken = [self._queue.popleft() for _ in range(n)]
        out: list[tuple[int, bytes]] = []
        for seq, item in taken:
            if isinstance(item, bytes):
                out.append((seq, item))
                continue
            with self._lock:
                self._deferred_chars -= item.size
            if until is not None and time.monotonic() >= until:
                self._drop_taken(seq)  # exit budget spent: no hashing past it; an exact gap instead
                continue
            try:
                item.finish(item.event)
                body = orjson.dumps(item.event)
                out.append((seq, b'{"seq":%d,' % seq + body[1:]))
            except Exception as exc:  # noqa: BLE001 - one bad event must not stop the sender
                logger.warning("memvoy: event dropped while finishing it (%s)", type(exc).__name__)
                self._drop_taken(seq)
        return out

    def _drop_taken(self, seq: int) -> None:
        with self._lock:
            self._in_flight -= 1
            self.dropped_total += 1
        self._add_dropped([seq])

    def _collect_dropped(self) -> None:
        with self._lock:
            ranges, self._caller_dropped = self._caller_dropped, []
            if ranges:
                self._clean = False
        if ranges:
            self._dropped_ranges = _merge(self._dropped_ranges + ranges)

    def _add_dropped(self, seqs: list[int]) -> None:
        self._dropped_ranges = _merge(self._dropped_ranges + to_ranges(seqs))

    def _destination(self) -> str:
        assert self._settings.token is not None
        return destination(self._settings.token)

    def _header(self) -> dict[str, object]:
        if self._producer_header is None:
            hasher = self._settings.hasher
            assert hasher is not None
            header: dict[str, object] = {"id": self.id, "kind": self.kind}
            if self.kind == "sdk":
                header["agent"], source = _context.producer_agent(self._settings.agent)
                if source != "unknown":  # absent = unknown (design 5.1)
                    header["agent_source"] = source
            header.update(
                {
                    "sdk": self._sdk,
                    "host_hash": hasher.host(socket.gethostname()),
                    "started_at": self._started_at,
                    "max_buffer_events": self._capacity,
                }
            )
            self._producer_header = header
        return self._producer_header

    def _body(self, batch: _Batch, events: list[tuple[int, bytes]] | None = None) -> bytes:
        """The envelope for `batch`, carrying `events` (its events as sent: optional fields the
        collector lacks left out) or else its own."""
        events = batch.events if events is None else events
        if batch.count_only:
            return orjson.dumps(
                {
                    "schema_version": self._schema_version,
                    "producer": self._header(),
                    "batch": {
                        "sent_at": _utc_now(self._clock),
                        "priority": "live",
                        "unrouted": unrouted_total,
                    },
                    "events": [],
                }
            )
        seqs = [s for s, _ in events]
        if batch.orphan_dropped is not None:  # a dead producer's file: its own identity and bookkeeping
            source = batch.source
            assert source is not None
            producer, highest = source.producer, max([source.highest, *seqs])
            merged = _merge(batch.orphan_dropped + source.rejected)
            dropped = merged[:MAX_DROPPED_RANGES]
            if len(merged) > MAX_DROPPED_RANGES:
                # Past the schema cap: the rest waits in `rejected`, which keeps the file until a later
                # (empty) batch reports it. One frame per chunk is read for its drops, so no split frames.
                source.rejected = _merge(source.rejected + merged[MAX_DROPPED_RANGES:])
            batch.reported = [list(r) for r in dropped]
        else:
            with self._lock:
                highest = self._next_seq - 1
            producer = self._header()
            batch.reported = dropped = [list(r) for r in self._dropped_ranges[:MAX_DROPPED_RANGES]]
        envelope = {
            "schema_version": self._schema_version,
            "producer": producer,
            "batch": {
                "seq_from": min(seqs) if seqs else highest,
                "seq_to": max(seqs) if seqs else highest,
                "highest_seq_assigned": highest,
                "dropped": dropped,
                "sent_at": _utc_now(self._clock),
                "priority": batch.priority,
            },
        }
        if self.kind == "sdk" and batch.orphan_dropped is None:  # this process's count, own batches only
            envelope["batch"]["unrouted"] = unrouted_total  # type: ignore[index]
        if batch.close:
            envelope["close"] = {"final_seq": highest}
        envelope["events"] = []  # last, so the pre-serialized events are spliced in at the end
        head = orjson.dumps(envelope)
        assert head.endswith(b"[]}")
        return head[:-3] + b"[" + b",".join(e for _, e in events) + b"]}"

    def _heartbeat(self) -> None:
        """An empty batch: the producer is alive, the drops not yet acknowledged, `batch.unrouted`. With
        no seq assigned yet there is nothing to report but unrouted events: a count-only batch, or
        nothing (a batch must not claim a seq it never assigned)."""
        self._report_due = False
        with self._lock:
            assigned = self._next_seq > 0
        if assigned:
            self._send(_Batch([]))
        elif self.kind == "sdk" and unrouted_total > 0:
            self._send(_Batch([], count_only=True))
        else:
            self._last_send = time.monotonic()

    def report_soon(self) -> None:
        """Send a batch at the next sender step (one carrying `batch.unrouted`)."""
        self._report_due = True
        self._wake.set()

    def _send(self, batch: _Batch, until: float | None = None) -> None:
        self._last_send = time.monotonic()
        self._probe = False
        if self._transport is None:
            self._transport = HttpTransport(self._settings, user_agent=self._sdk)
        if batch.count_only:
            self._send_count(batch, until)
            return
        try:
            if time.monotonic() >= self._caps_due:
                self._fetch_capabilities(self._transport, until)
            applied = self._omitter.apply(batch.events)
            if applied.held:  # kinds or required fields the collector lacks: hold those, send the rest
                self.unsupported = applied.lacks
                held, batch = self._split(batch, [applied.held, applied.kept])
                self._hold_events(held, "unsupported", applied.lacks)
                if not batch.events:
                    return
            resp = self._transport.post(self._compressor.compress(self._body(batch, applied.events)), until)
        except (OSError, http.client.HTTPException) as exc:
            self.last_status, self.last_error_class = None, type(exc).__name__
            self._retry_later(batch, None)
            return
        self.last_status = resp.status
        if resp.status == 202:
            self._acknowledged(batch)
        elif resp.status == 400:
            self._refused(batch, resp.body, until)
        elif resp.status == 413 and len(batch.events) > 1:
            mid = len(batch.events) // 2
            self._retry.extendleft(reversed(self._split(batch, [batch.events[:mid], batch.events[mid:]])))
            self._next_attempt = 0.0
        elif resp.status == 413:
            self._discard(batch)
            logger.warning("memvoy: dropped an event larger than the collector limit")
        else:
            unverified = resp.status == 403 and error_code(resp.body) == "agent_unverified"
            if unverified and self._attempt == 0:
                logger.warning(
                    "memvoy: collector refuses this token's agent names (agent_unverified): use a "
                    "per-agent token; events are kept in the spill file and retried"
                )
            self._retry_later(batch, parse_retry_after(resp.retry_after), quiet=unverified)

    def _send_count(self, batch: _Batch, until: float | None) -> None:
        """A count-only batch is a snapshot (the count is cumulative, the next one supersedes it): never
        spilled, retried or held. A collector older than memvoy#141 refuses it (400): the count then
        stays local (`status()["unrouted"]`), logged once; any other failure waits for the next one."""
        transport = self._transport
        assert transport is not None
        try:
            if time.monotonic() >= self._caps_due:
                self._fetch_capabilities(transport, until)
            resp = transport.post(self._compressor.compress(self._body(batch)), until)
        except (OSError, http.client.HTTPException) as exc:
            self.last_status, self.last_error_class = None, type(exc).__name__
            return
        self.last_status = resp.status
        if resp.status == 400:  # a collector older than memvoy#141; other statuses: the next one resends
            self._log_once(
                "count_only",
                "memvoy: the collector does not take the count of uncaptured events; it is kept in "
                "status() only",
            )
        elif resp.status != 202:
            logger.debug(
                "memvoy: count of uncaptured events not taken (status %d); sent again later", resp.status
            )

    def _refused(self, batch: _Batch, body: bytes, until: float | None) -> None:
        """A 400. Never discarded (briefs/sdk-capabilities.md): a collector older than this SDK, or a
        bad event, shows as lag, not loss. A code one event can cause: retried once with capabilities
        fetched again, then the refused event is held and the rest moves on (one bad event must not
        stop the line). Any other code refuses every batch alike: kept and retried with backoff."""
        code = error_code(body)
        if code == "unsupported_schema_version":
            logger.warning("memvoy: collector does not accept schema version %d", self._schema_version)
            if self._schema_version != 1:
                # A collector rolled back, or one stale node of a rolling deploy: v1 at once (as to an
                # unknown collector), and a full capabilities fetch (no If-None-Match, or a 304 would keep
                # v1 for good) once the refresh interval has passed, so the v1 resend goes out first.
                self._schema_version, self._omitter.plan = 1, _capabilities.V1
                self._caps_etag = None
                self._caps_due = time.monotonic() + _capabilities.REFRESH_S
                self._retry_later(batch, None)
            else:
                self._caps_due = 0.0
                self._retry_later(batch, None, delay=self._schema_retry_s)
            return
        self.last_reject = code if code in REJECT_CODES else "unknown"
        if code in EVENT_CODES and batch.events:
            if not batch.retried:
                batch.retried = True
                if time.monotonic() - self._caps_at >= CAPS_FRESH_S:  # else the answer would not change
                    self._caps_due = 0.0
                    self._retry.appendleft(batch)  # at once, after the capabilities fetch
                    self._next_attempt = 0.0
                    return
            named = event_seq(body, [s for s, _ in batch.events])
            if named is None and not batch.isolating:
                accepted = self._accepts_empty(batch, until)
                if accepted is None:  # no answer: try the whole batch again later
                    self._retry_later(batch, None)
                    return
                batch.isolating = accepted
                if accepted and len(batch.events) == 1:  # resent once: the collector may have changed
                    self._retry.appendleft(batch)  # between the refusal and the probe
                    self._next_attempt = 0.0
                    return
            if named is not None or batch.isolating:
                self._isolate(batch, named, code)
                return
        if self._attempt == 0:
            logger.warning(
                "memvoy: collector rejected a batch (%s); it is kept in the spill file and retried",
                self.last_reject,
            )
        self._caps_due = 0.0
        self._retry_later(batch, None, quiet=True)

    def _accepts_empty(self, batch: _Batch, until: float | None) -> bool | None:
        """Whether the collector accepts an empty batch from `batch`'s producer (reporting no drops):
        if so, a 400 for `batch` without `event_seq` comes from one of its events. None: no answer."""
        probe = _Batch([], batch.priority, counted=False, source=batch.source)
        probe.orphan_dropped = batch.orphan_dropped  # the same drop report: a header just like the batch's
        assert self._transport is not None
        try:
            resp = self._transport.post(self._compressor.compress(self._body(probe)), until)
        except (OSError, http.client.HTTPException) as exc:
            self.last_status, self.last_error_class = None, type(exc).__name__
            return None
        self.last_status = resp.status
        if resp.status == 202 and probe.reported:  # the drops it carried are acknowledged
            if probe.orphan_dropped is not None:
                assert probe.source is not None
                probe.source.rejected = subtract(probe.source.rejected, probe.reported)
            else:
                self._dropped_ranges = subtract(self._dropped_ranges, probe.reported)
        return True if resp.status == 202 else False if resp.status == 400 else None

    def _isolate(self, batch: _Batch, named: int | None, code: str) -> None:
        """Hold the refused event: `named`, or the batch's only event; else halve the batch and send
        both halves again (at once, before anything else)."""
        events = batch.events
        iso = batch.iso
        if iso is None:
            iso = batch.iso = _Iso(len(events))
        both_halves = named is None and batch.pair is not None and batch.pair[0]
        if batch.pair is not None:
            batch.pair[0] = True
        if len(events) == 1 or both_halves or iso.held >= min(ISOLATE_MAX, max(2, iso.total // 4)):
            iso.held += len(events)  # past the budget: kept whole, not searched one by one
            self._hold_events(batch, code)
            return
        if named is None:
            mid = len(events) // 2
            halves = self._split(batch, [events[:mid], events[mid:]])
            pair = [False]
            for half in halves:
                half.pair = pair
            self._retry.extendleft(reversed(halves))
        else:
            i = [s for s, _ in events].index(named)
            before, bad, after = self._split(batch, [events[:i], events[i : i + 1], events[i + 1 :]])
            iso.held += 1
            self._hold_events(bad, code)
            self._retry.extendleft([p for p in (after, before) if p.events])
        self._next_attempt = 0.0

    def _split(self, batch: _Batch, groups: list[list[tuple[int, bytes]]]) -> list[_Batch]:
        """`batch` as one batch per group of its events. A replayed batch's file moves past it once
        every piece is done (_Part); an empty piece is done at once."""
        part = _Part(batch, len(groups)) if batch.source is not None else None
        pieces = []
        for events in groups:
            piece = _Batch(events, batch.priority, counted=batch.counted, source=batch.source)
            piece.end, piece.orphan_dropped, piece.part_of = batch.end, batch.orphan_dropped, part
            piece.retried, piece.isolating, piece.iso = batch.retried, batch.isolating, batch.iso
            pieces.append(piece)
        for piece in pieces:
            if not piece.events:
                self._settled(piece, True)
        return pieces

    def _hold_events(self, batch: _Batch, code: str, lacks: str | None = None) -> None:
        """Keep `batch`'s events, which the collector refuses one by one, in the held file of their
        producer (retried hourly, _next_held), so the rest of the line moves on. A held event refused
        again in its round goes to its file's next version (SpillFile.keep), never appended to the file
        itself. Not written (spill full or failing): dropped as exact seqs, like a full spill file."""
        if not batch.events:
            return
        source = batch.source
        if source is not None and source.held:
            try:
                with self._fd_lock:
                    source.keep(self._compressor, batch.events)
            except OSError as exc:  # the file is complete as it is: its round starts over next time
                logger.warning("memvoy: held file rewrite failed (%s)", type(exc).__name__)
                self._settled(batch, False)
                with self._fd_lock:
                    self._restart_held(source)
                return
            source.seen.update(s for s, _ in batch.events)
            self._settled(batch, True)
            return
        foreign = batch.orphan_dropped is not None
        assert source is not None or not foreign
        target = self._held_file(source.producer if foreign and source is not None else self._header())
        with self._lock:
            highest = self._next_seq - 1
        if foreign and source is not None:
            highest = source.highest
        written = target is not None and self._write_held(target, batch.events, highest)
        if not written:
            logger.warning("memvoy: could not keep %d refused event(s); dropped", len(batch.events))
            self._discard(batch)
            return
        assert target is not None
        target.count += len(batch.events)
        self.held_code = code
        if (lacks or code) not in self._held_logged:
            self._held_logged.add(lacks or code)
            if lacks is not None:
                logger.error(
                    "memvoy: the collector does not accept %s, which this SDK must send; those events "
                    "are kept in the spill directory and retried hourly until the server is upgraded",
                    lacks,
                )
            else:
                logger.warning(
                    "memvoy: collector refused an event (%s); it is kept in the spill directory and "
                    "retried hourly, the other events are sent",
                    code,
                )
        if source is None:
            self._uncount(batch)
        else:
            self._settled(batch, True)

    def _held_file(self, producer: dict[str, object]) -> SpillFile | None:
        pid = str(producer["id"])
        held = self._held_target(pid)
        if held is not None:
            return held
        try:
            with self._fd_lock:
                held = SpillFile.create(
                    self._settings.spill_dir, producer, self._destination(), f"{pid}.held.{new_ulid()}"
                )
                held.held = True
                if not self._held and not self._held_round:
                    self._held_due = time.monotonic() + self._held_retry_s
                self._held[held.path] = held
        except OSError as exc:
            logger.warning("memvoy: held file not created (%s)", type(exc).__name__)
            return None
        return held

    def _write_held(self, target: SpillFile, events: list[tuple[int, bytes]], highest: int) -> bool:
        try:
            frame = encode_frame(self._compressor, events, highest, [])
            target.append(frame, self._settings.spill_max_mb * MB, self._settings.spill_dir)
            return True
        except (OSError, SpillFullError) as exc:
            logger.warning("memvoy: held file write failed (%s)", type(exc).__name__)
            return False

    def _fetch_capabilities(self, transport: HttpTransport, until: float | None) -> None:
        """Ask the collector what it accepts (sender thread) and choose the schema version to send
        (`_capabilities.choose`). A network error propagates: the send fails as it would have. A 404 (a
        collector older than the endpoint, so older than v2) means v1, with v2-only content left out.
        Any other answer keeps the current version and plan and asks again later."""
        resp = transport.get(_capabilities.PATH, until, self._caps_etag)
        now = time.monotonic()
        if resp.status in (200, 304, 404):
            self._caps_at = now
        if resp.status == 304:  # unchanged since the last 200: keep the plan
            self._caps_due = now + _capabilities.REFRESH_S
            return
        self._caps_etag = None
        if resp.status == 404:  # older than the endpoint, so older than v2
            self._set_version(_capabilities.choose(None))
            self._caps_due = now + _capabilities.REFRESH_S
            return
        if resp.status == 200:
            try:
                versions = _capabilities.parse(resp.body)
            except _capabilities.CapabilitiesError:
                versions = None
            if versions is not None:
                self._set_version(_capabilities.choose(versions))
                etag = resp.etag
                self._caps_etag = etag if etag is not None and _ETAG.fullmatch(etag) else None
                self._caps_due = now + _capabilities.REFRESH_S
                return
        self._log_once(
            "fetch", "memvoy: collector capabilities unavailable (status %d); retrying", resp.status
        )
        self._caps_due = now + _capabilities.RETRY_S

    def _set_version(self, chosen: tuple[int, _capabilities.Plan] | None) -> None:
        if chosen is None:  # neither v1 nor v2: its batches get unsupported_schema_version, hourly
            self._log_once(
                "version", "memvoy: collector accepts neither schema version 1 nor %d", SCHEMA_VERSION
            )
            chosen = (SCHEMA_VERSION, _capabilities.EMPTY)
        self._schema_version = chosen[0]
        self._set_plan(chosen[1])

    def _set_plan(self, plan: _capabilities.Plan) -> None:
        self._omitter.plan = plan
        if self.unsupported not in plan.hold.values():
            self.unsupported = None

    def _log_once(self, key: str, msg: str, *args: object) -> None:
        if key not in self._caps_logged:
            self._caps_logged.add(key)
            logger.warning(msg, *args)

    def _acknowledged(self, batch: _Batch) -> None:
        if batch.counted:
            with self._lock:
                self._in_flight -= len(batch.events)
        if batch.source is not None and batch.source.held:
            batch.source.count = max(0, batch.source.count - len(batch.events))
            batch.source.seen.update(s for s, _ in batch.events)  # settled: a later copy is skipped
        if batch.orphan_dropped is not None:
            assert batch.source is not None
            batch.source.rejected = subtract(batch.source.rejected, batch.reported)
        elif batch.reported:
            self._dropped_ranges = subtract(self._dropped_ranges, batch.reported)
        self._settled(batch, True)
        if self._attempt:
            logger.info("memvoy: collector reachable again")
        self._attempt = 0

    def _discard(self, batch: _Batch) -> None:
        """Only for a single event over the collector's size limit (413), which no retry can deliver,
        and refused events no held file could take."""
        if batch.counted:
            with self._lock:
                self._in_flight -= len(batch.events)
        if batch.source is not None and batch.source.held:
            batch.source.count = max(0, batch.source.count - len(batch.events))
            batch.source.seen.update(s for s, _ in batch.events)  # settled: a later copy is skipped
        if batch.orphan_dropped is not None:
            # Seqs of the dead producer given up here: reported in its next batch's `dropped` (the
            # sequencer ledgers them as a buffer_overflow gap; batch v1 has no reason field).
            # A rejected batch with no events was that report itself: give it up rather than loop.
            source = batch.source
            assert source is not None
            seqs = [s for s, _ in batch.events]
            source.rejected = _merge(source.rejected + to_ranges(seqs)) if seqs else []
            self._settled(batch, True)
            return
        self._settled(batch, True)
        with self._lock:
            self.dropped_total += len(batch.events)
        self._add_dropped([s for s, _ in batch.events])

    def _retry_later(
        self, batch: _Batch, retry_after: float | None, delay: float | None = None, quiet: bool = False
    ) -> None:
        """Back off. A batch read from a spill file stays there; any other goes to the own spill."""
        if self._attempt == 0 and not quiet:
            logger.warning(
                "memvoy: send failed (status %s, %s); retrying with backoff",
                self.last_status,
                self.last_error_class if self.last_status is None else "-",
            )
        if batch.source is None:
            self._spill_batch(batch)
        else:
            self._settled(batch, False)  # stays in its file
        if delay is None:
            delay = backoff_delay(self._attempt, retry_after, self._rng, self._backoff_base_s)
        self._next_attempt = time.monotonic() + delay
        self._attempt += 1
        self._probe = True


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


def _flush(producers: list[Producer], timeout: float) -> bool:
    """flush() of several producers at once: all are hurried first, then waited for within one budget."""
    end = time.monotonic() + max(0.0, timeout)
    for p in producers:
        with p._lock:
            p._hurry += 1
        p._wake.set()
    try:
        accepted = True
        for p in producers:
            with p._done:
                accepted = p._done.wait_for(p._all_accepted, max(0.0, end - time.monotonic())) and accepted
        return accepted
    finally:
        for p in producers:
            with p._lock:
                p._hurry -= 1


def _shutdown(producers: list[Producer], timeout: float | None) -> None:
    """shutdown() of several producers at once: they drain side by side within one budget (default
    MEMVOY_SHUTDOWN_MS, the process's exit budget, not one per producer), then share one spill grace."""
    started = time.monotonic()
    waiting: list[tuple[Producer, threading.Thread]] = []
    for p in producers:
        budget = p._settings.shutdown_ms / 1000.0 if timeout is None else max(0.0, timeout)
        thread = p._thread
        with p._lock:
            first = not p._closing
            if first:
                p._deadline = started + budget
                p._closing = True
        if thread is None or thread is threading.current_thread():
            continue
        if first:
            p._stop.set()  # ends an error pause; the sender drains before it stops
            p._wake.set()
        waiting.append((p, thread))
    for p, thread in waiting:
        thread.join(max(0.0, p._deadline - time.monotonic()))
    late = [(p, thread) for p, thread in waiting if thread.is_alive()]
    for p, _ in late:
        transport = p._transport
        if transport is not None:
            transport.abort()  # a request that began before shutdown, with its own 5 s deadline
    grace_end = time.monotonic() + SPILL_GRACE_S
    for p, thread in late:
        thread.join(max(0.0, grace_end - time.monotonic()))
        if thread.is_alive():
            with p._lock:
                unsent = len(p._queue) + p._in_flight
            logger.warning("memvoy: sender did not stop at exit; %d events neither sent nor spilled", unsent)


# The process's producers (Identity Q3): one per agent file in use, keyed by its (pinned) agent name, or
# one under None for settings from the environment. Replaced whole under _create_lock, never changed in
# place, so the hot path and the exit, signal and fork hooks read it without the lock.
_create_lock = threading.Lock()
_producers: dict[str | None, Producer] = {}
_exit_hooks = False


def _key(settings: Settings) -> str | None:
    return settings.agent if settings.agent_pinned else None


def producers() -> list[Producer]:
    """Every producer created in this process (since the last fork), in creation order."""
    return list(_producers.values())


def current() -> Producer | None:
    """The first producer created in this process (the only one unless several agent files are in use),
    without creating one."""
    return next(iter(_producers.values()), None)


def get(settings: Settings) -> Producer | None:
    """The producer for `settings` (its agent file, or the environment), created and started on its
    first captured event (design 9.2)."""
    global _producers
    key = _key(settings)
    p = _producers.get(key)
    if p is not None or not settings.enabled:
        return p
    with _create_lock:
        p = _producers.get(key)
        if p is None:
            p = Producer(settings)
            p.start()
            _producers = {**_producers, key: p}
            _install_exit_hooks(settings)
        return p


def _siblings() -> frozenset[str]:
    """Spill destinations of every agent file of this process: an orphan scan leaves their files for
    their own producers, even long-unused ones (a lazy producer may not have started yet)."""
    settings = _config.loaded()  # never loads them here, on the sender thread
    routing = settings.routing if settings is not None else None
    if routing is None:
        return frozenset()
    return frozenset(destination(s.token) for s in routing.agents.values() if s.token is not None)


def flush_all(timeout: float = 0.5) -> bool:
    """flush() every producer within one `timeout`; True also when there is none."""
    return _flush(producers(), timeout)


def shutdown_all(timeout: float | None = None) -> None:
    """shutdown() every producer within one budget (default MEMVOY_SHUTDOWN_MS)."""
    _shutdown(producers(), timeout)


def status() -> dict[str, object]:
    """For operators: `agents` maps each producer's agent (the agent file's name, or "" for the
    environment's) to its status(); `unrouted` counts events of agents with no agent file when there
    is no default file (several files, no MEMVOY_AGENT): not captured, but reported (`count_unrouted`)."""
    return {"agents": {key or "": p.status() for key, p in _producers.items()}, "unrouted": unrouted_total}


unrouted_total = 0  # events not captured: no agent file for their agent and no default file


def count_unrouted(reporter: Settings) -> None:
    """An event that has no producer of its own (several agent files, no default, its agent has none):
    not captured, but counted. Every SDK batch of this process carries the cumulative count as
    `batch.unrouted` (ledgered on producer.batch; the platform raises a config notice; DECISIONS
    2026-12-19, asks d35863bb A and 5d6ff746 A). `reporter`'s producer (the first agent file by name)
    is started, so the count is reported even when nothing of the process is captured: while it has
    assigned no seq, its heartbeats and its last batch at exit are count-only (memvoy#141), never an
    event and never a seq. The first unrouted event is reported at once, later ones with the next batch."""
    global unrouted_total
    with _create_lock:
        unrouted_total += 1
        first = unrouted_total == 1
    p = get(reporter)
    if first and p is not None:
        p.report_soon()


def _at_exit() -> None:
    shutdown_all()


def _install_exit_hooks(settings: Settings) -> None:
    """Once per process, at the first producer (called with _create_lock held)."""
    global _exit_hooks
    if _exit_hooks:
        return
    _exit_hooks = True
    atexit.register(_at_exit)
    if settings.handle_sigterm:
        if threading.current_thread() is threading.main_thread():
            _chain_sigterm(settings.shutdown_ms / 1000.0)
        else:
            logger.warning("memvoy: SIGTERM handler not installed (first event not on the main thread)")


def _chain_sigterm(budget: float) -> None:
    """MEMVOY_HANDLE_SIGTERM=1: flush, then run the previous handler. A Python handler may shut down
    gracefully and keep serving meanwhile, so only flush() runs before it and atexit closes later; before
    the default action, which ends the process with no atexit, shutdown() runs (spill, close)."""
    previous = signal.getsignal(signal.SIGTERM)
    final = not callable(previous) and previous != signal.SIG_IGN  # SIG_DFL, or set outside Python

    def on_sigterm(signum: int, frame: types.FrameType | None) -> None:
        # The signal may have interrupted a capture() on this thread holding a producer's lock: then
        # its flush would wait for it until its timeout. That producer is skipped instead.
        free: list[Producer] = []
        for p in producers():
            if p._lock.acquire(timeout=0.05):
                p._lock.release()
                free.append(p)
        if free:
            t = threading.Thread(target=_shutdown if final else _flush, args=(free, budget), daemon=True)
            t.start()
            t.join(budget + SPILL_GRACE_S)
        if callable(previous):
            previous(signum, frame)
        elif final:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGTERM)

    signal.signal(signal.SIGTERM, on_sigterm)


_fork = threading.local()  # per forking thread: the producers and the locks held across the fork
_abandoned: list[Producer] = []  # parents' producers in a child, never freed (see _forget_in_child)
FORK_LOCK_TIMEOUT_S = 1.0  # a fork from a signal handler may interrupt a holder on the same thread


def _before_fork() -> None:
    held: list[threading.Lock] = []
    if _create_lock.acquire(timeout=FORK_LOCK_TIMEOUT_S):
        held.append(_create_lock)
    ps = producers()
    for p in ps:
        for lock in (p._fd_lock, p._lock):  # spill fds settled; the queue not caught mid-change
            if lock.acquire(timeout=FORK_LOCK_TIMEOUT_S):
                held.append(lock)
    _fork.producers, _fork.held = ps, held
    _register_pool_exit()


def _release_fork_locks() -> None:
    for lock in reversed(_fork.held):
        lock.release()
    _fork.held = []


def _after_fork_in_parent() -> None:
    _release_fork_locks()
    _fork.producers = []


def _after_fork_in_child() -> None:
    """The child starts with no producer: its first event for an agent makes that agent's producer with
    a new producer id, an empty queue and its own sender thread (design 9.8, B1, C8)."""
    global _producers, _create_lock
    _create_lock = threading.Lock()  # a holder the fork hook timed out on does not exist here
    ps = _fork.producers
    _fork.producers = []
    for p in ps:
        _abandoned.append(p)
        p._forget_in_child()
    _producers = {}
    _release_fork_locks()


class _Anchor:
    """Weak-referenceable owner of the multiprocessing after-fork registration."""


_anchor = _Anchor()
_pool_hooked: set[str] = set()


def _register_pool_exit() -> None:
    """multiprocessing and billiard (Celery prefork) children end with os._exit, after their own exit
    functions but without atexit: flush there too."""
    for name in ("multiprocessing.util", "billiard.util"):
        util = sys.modules.get(name)
        if util is None or name in _pool_hooked:
            continue
        _pool_hooked.add(name)

        def in_child(_: object, util: types.ModuleType = util) -> None:
            util.Finalize(None, _at_exit, exitpriority=0)

        util.register_after_fork(_anchor, in_child)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_before_fork, after_in_parent=_after_fork_in_parent, after_in_child=_after_fork_in_child
    )
