"""Hosted Mem0 (Mem0 Platform, api.mem0.ai): discover, snapshot, changes and reconcile (design 10.3-10.5;
plan: memvoy-hub briefs/mem0-platform-connector-plan.md).

Reads one Mem0 Platform project through `mem0_platform_api.PlatformClient`, which can call read routes
only (Mem0 has no read-only keys). Memory text is hashed by the builder and dropped. Every app that
writes to the project is followed, whatever its language (the OpenClaw TypeScript plugin included),
because the connector reads the service, not the app.

Config: `project_id` (required: it names the store, and the key's own project from /v1/ping/ must match
it), optional `host` (the API base URL, default https://api.mem0.ai), `store_ref` (MEMVOY_STORE_REF
syntax), `poll_lag_s` (default 30) and `requests_per_s` (default 1). `ro_credentials`: {"api_key"}.

Scope keys are user_id, agent_id, app_id and run_id (Mem0 returns the run as `session_id`). A key the
memory does not carry is left out, never sent empty, so a writer that drops a tag is visible.

Mem0's list route has no documented sort order, so pages of one query cannot be trusted to add up.
Every read is therefore a **window** on `updated_at` that fits in one page (200): one request, whose
`count` must equal the rows returned (asked twice at most, then `UnstableListing`). When more match,
the window's upper bound is halved (each probe costs one request) and the next window starts where it
ended. The width of the last window that fit is kept and doubled, so quiet stretches are crossed in few
requests; each walk keeps its own width, and polling keeps another. Windows overlap by OVERLAP_S, and
rows at or before the previous position are filtered out locally.

The host times every call (and every next() of a generator), and requests run at `requests_per_s`, so
no call makes an unbounded number of requests: reconcile yields PAUSE after every request, and
`changes()` stops after CHANGES_BUDGET_S (more=True, so the host calls again; the narrowed width is
kept), except inside the full read of one instant: that read cannot be resumed (the listing order is
unstable), so it runs to its end, ceil(count / page size) requests. HTTP(S) proxies from the
environment are not used: the key goes to `host` directly.
- `changes()` reads (cursor, now - poll_lag_s]. The lag leaves time for Mem0's asynchronous adds and for
  clock skew. The cursor is `u:<updated_at>|<id>` like pgvector's. Versions between polls are missed,
  so precision is `coarse`.
- `snapshot_all()` and `reconcile()` walk the whole project window by window, oldest first. The last
  window is open-ended, so a memory updated during the pass is still seen.
- `reconcile()` sends `version.observed` for ids not in `known`, and `record.absent` for known ids the
  walk did not see. An id is only reported absent after GET answers Mem0's "Memory not found": first
  /v1/ping/ again (a key rotated or re-scoped to another project since the start would answer "not
  found" for every id: ProjectMismatch or AuthFailed ends the pass with an error and no absence), then
  a random sample of up to VERIFY_MAX candidates one by one, and the rest only if every sampled one
  was gone. Then a `poll_window` gap for missed rows, and `reconcile.done`. A memory Mem0 expired
  (hidden from the listing, still served by GET) is sent with its `expires_at`, then as absent: the
  control plane reads that as an expiry, not an unmanaged delete.
- Every version carries `expires_at` (Mem0 `expiration_date`). History is `full`: `get_version` reads
  the history route (`ref` = history row id). `observe_ids` (webhook hints) is the contract default
  over `get`, which returns None only for a positive "Memory not found!".
"""

from __future__ import annotations

import random
import time
import uuid
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from memvoy import _storeref

from . import mem0_probe as probe_mod
from . import register
from .contract import (
    PAUSE,
    UNKNOWN,
    Capabilities,
    ChangeBatch,
    Connector,
    Observation,
    ObservationMode,
    Pause,
    Record,
    ScopeInfo,
    SideCopy,
    Unknown,
)
from .emitter import Builder, utc_ts
from .mem0_platform_api import DEFAULT_BASE_URL, MAX_PAGE_SIZE, PlatformClient, PlatformError

SCOPE_FIELDS = (
    ("user_id", "user_id"),
    ("agent_id", "agent_id"),
    ("app_id", "app_id"),
    ("run_id", "session_id"),
)
ENTITY_KEYS = {"user": "user_id", "agent": "agent_id", "app": "app_id", "run": "run_id"}
EVERYTHING: dict[str, Any] = {"OR": [{key: "*"} for key, _ in SCOPE_FIELDS]}
CHANGES_BUDGET_S = 5.0  # one changes() call stops requesting after this (the host times calls at 30 s;
# the last request may still take retry_budget_s + its timeout)
OVERLAP_S = 1.0  # the API may compare stamps at a coarser precision
MIN_SPAN = timedelta(seconds=OVERLAP_S)
POLL_LAG_S = 30
MAX_POLL_LAG_S = 3600
RECENT_S = 3600  # reconcile without a cursor: an unknown row this recent may just not be polled yet
VERIFY_MAX = 50  # absences confirmed one by one per reconcile pass
MAX_ENTITY_PAGES = 200
FLOOR = datetime(2023, 1, 1, tzinfo=timezone.utc)  # before Mem0 Platform: the start of the first window
CURSOR_PREFIX = "u:"

Key = tuple[datetime, str]
_monotonic = time.monotonic  # tests replace it with a slow clock
Steps = Generator[bool, None, Any]  # yields after each request but the last: one request per step.
# The value is True inside the full read of one instant (FORCED), which a caller must not cut short.
FORCED = True


@dataclass(frozen=True)
class _Over:
    """A window holding more than one page: its count and the sorted stamps of the page read."""

    count: int
    stamps: list[datetime]


class _Span:
    """The width of the last window that fit in one page, kept per walk (and one for polling)."""

    width: timedelta | None = None


class UnstableListing(PlatformError):
    """A window's pages did not add up to its count twice in a row (rows moving while read)."""


class ListingIncomplete(PlatformError):
    """Reconcile: an id missing from the listing was still there when fetched, so the listing cannot
    be trusted for the unverified ids; they are left for the next pass."""


def _stamp(value: object) -> datetime | None:
    text = utc_ts(value)
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc) if text else None


_NO_STAMP = datetime.min.replace(tzinfo=timezone.utc)


def _sort_stamp(value: object) -> datetime:
    return _stamp(value) or _NO_STAMP


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _cursor(key: Key) -> str:
    return f"{CURSOR_PREFIX}{_iso(key[0])}|{key[1]}"


def _parse_cursor(cursor: str | None) -> Key | None:
    if cursor is None:
        return None
    if not isinstance(cursor, str) or not cursor.startswith(CURSOR_PREFIX) or "|" not in cursor:
        raise ValueError("not a mem0_platform cursor")
    ts, _, native_id = cursor[len(CURSOR_PREFIX) :].rpartition("|")
    stamp = _stamp(ts)
    if stamp is None or len(native_id) > 128:
        raise ValueError("not a mem0_platform cursor")
    return stamp, native_id


def _sort_key(row: Mapping[str, Any]) -> Key:
    """The key of a row `_read` returned (every such row has one)."""
    key = _key(row)
    assert key is not None
    return key


UTC_PLUS_14 = timezone(timedelta(hours=14))


def _expiry(row: Mapping[str, Any]) -> str | None | Unknown:
    """Mem0 `expiration_date` as the wire expires_at: None for no expiry, UNKNOWN when the field is
    missing. A date alone is its earliest possible instant (00:00 at UTC+14, schemas version.observed);
    an unreadable value is UNKNOWN, never "no expiry"."""
    if "expiration_date" not in row:
        return UNKNOWN
    value = row["expiration_date"]
    if value is None:
        return None
    if isinstance(value, str) and len(value) == 10:
        try:
            day = datetime.strptime(value, "%Y-%m-%d")
        except ValueError:
            return UNKNOWN
        return _iso(day.replace(tzinfo=UTC_PLUS_14))
    return utc_ts(value) or UNKNOWN


UTC_MINUS_12 = timezone(timedelta(hours=-12))


def _expired(row: Mapping[str, Any], now: datetime) -> bool | None:
    """True when Mem0 has surely expired the row, False when it surely has not, None in between. The
    wire expires_at of a date alone is its earliest instant, but whether Mem0 still serves it is
    decided at the latest (the end of the date at UTC-12): until then the row is neither present
    nor gone."""
    expiry = _expiry(row)
    if not isinstance(expiry, str):
        return False
    earliest = _stamp(expiry)
    if earliest is None:
        return False
    value = row.get("expiration_date")
    if isinstance(value, str) and len(value) == 10:
        latest = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC_MINUS_12) + timedelta(days=1)
        if now >= latest:
            return True
        return None if now >= earliest else False
    return earliest <= now


def _key(row: Mapping[str, Any]) -> Key | None:
    stamp, native_id = _stamp(row.get("updated_at")), row.get("id")
    return (stamp, native_id) if stamp is not None and isinstance(native_id, str) and native_id else None


@register
class Mem0PlatformConnector(Connector):
    name = "mem0_platform"
    kind = "mem0"
    backend = "platform"
    store_lib = "Mem0 Platform API v3"
    credentials_read = "Mem0 project API key (Mem0 has no read-only keys; only read routes are called)"
    limits = {"poll_interval_s": 60, "reconcile_interval_s": 300}

    _client: PlatformClient | None = None
    _confirmed = False
    _poll_span: _Span | None = None

    def make_builder(self) -> Builder:
        project = self.config.get("project_id")
        if not isinstance(project, str) or not project:
            raise ValueError("config needs project_id")
        raw = self.config.get("store_ref")
        override = None
        if raw is not None:
            override = _storeref.parse_override(raw) if isinstance(raw, str) else None
            if override is None:
                raise ValueError("store_ref is not a valid store ref override")
        cfg = {"host": self.config.get("host") or DEFAULT_BASE_URL, "project_id": project}
        return Builder(
            self.hasher, "mem0", _storeref.store_ref(_storeref.MEM0_PLATFORM, cfg, self.hasher, override)
        )

    def capabilities(self) -> Capabilities:
        return Capabilities(
            history="full",
            change_detection="poll_updated_at",
            read_events=False,
            history_purge=False,
            native_versions=False,
            multi_get=False,
            # Mem0 documents no read-only API key (project READER is a member role, not a key scope), so
            # the key is taken as able to write; the client's route allowlist keeps Memvoy to reads.
            credential_can_write=True,
        )

    def side_copies(self) -> Sequence[SideCopy]:
        """Hosted Mem0 keeps entities and the conversation messages, but its API exposes neither, so
        they stay not verified on a deletion receipt; history is read through the history route. Whether
        Mem0's delete also purges hosted history is not checked yet."""
        return (
            SideCopy("entities", readable=False, checked=False),
            SideCopy("history", readable=True, checked=False),
            SideCopy("messages", readable=False, checked=False),
        )

    def probe(
        self,
        memory_ids: Iterable[str],
        scopes: Iterable[Mapping[str, str]] = (),
        sides: Iterable[str] | None = None,
    ) -> dict[str, probe_mod.SideProbe]:
        """Hosted side copies cannot be counted through the API: every one is `not_checkable`, so a
        receipt never calls them verified. The memories themselves are read with `get`."""
        probe_mod.memory_ids(memory_ids)
        probe_mod.subject_scopes(scopes)
        return probe_mod.not_checkable(probe_mod.side_names(sides))

    def subject_values(
        self,
        sides: Iterable[str] | None = None,
        max_rows: int = probe_mod.MAX_ROWS,
        max_values: int = probe_mod.MAX_VALUES,
    ) -> dict[str, probe_mod.SideValues]:
        """Hosted side copies cannot be read: every one is `not_checkable`."""
        return {side: probe_mod.SideValues(side, "not_checkable") for side in probe_mod.side_names(sides)}

    # ---- API -----------------------------------------------------------------------------------

    def _api(self) -> PlatformClient:
        """The client, after /v1/ping/ confirmed the key belongs to the configured project."""
        if self._client is None:
            key = self._credentials.get("api_key")
            if not isinstance(key, str) or not key:
                raise ValueError("ro_credentials need an api_key")
            rate = self.config.get("requests_per_s", 1.0)
            if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate <= 100:
                raise ValueError("requests_per_s must be a number in (0, 100]")
            host = self.config.get("host") or DEFAULT_BASE_URL
            self._client = PlatformClient(key, str(host), requests_per_s=float(rate))
        if not self._confirmed:
            self._client.confirm_project(str(self.config["project_id"]))
            self._confirmed = True
        return self._client

    def _lag(self) -> int:
        lag = self.config.get("poll_lag_s", POLL_LAG_S)
        if isinstance(lag, bool) or not isinstance(lag, int) or not 0 <= lag <= MAX_POLL_LAG_S:
            raise ValueError("poll_lag_s must be an integer from 0 to 3600")
        return lag

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def _bound(self) -> datetime:
        return self._now() - timedelta(seconds=self._lag())

    # ---- windows -------------------------------------------------------------------------------

    def _filters(self, base: Mapping[str, Any], lo: Key | None, hi: datetime | None) -> dict[str, Any]:
        parts: list[Mapping[str, Any]] = [base]
        if lo is not None:
            parts.append({"updated_at": {"gte": _iso(lo[0] - timedelta(seconds=OVERLAP_S))}})
        if hi is not None:
            parts.append({"updated_at": {"lte": _iso(hi)}})
        return dict(parts[0]) if len(parts) == 1 else {"AND": parts}

    def _read(
        self, base: Mapping[str, Any], lo: Key | None, hi: datetime | None, force: bool = False
    ) -> Steps:
        """Steps returning every memory in the window after `lo`, or the count when more than one page
        matches as _Over (unless `force`: then all pages are read, which only an order-stable listing can do,
        and every step yields FORCED)."""
        api = self._api()
        filters = self._filters(base, lo, hi)
        for attempt in range(2):
            if attempt:
                yield force
            first = api.list_memories(filters, 1, MAX_PAGE_SIZE)
            if first.count > MAX_PAGE_SIZE and not force:
                return _Over(first.count, sorted(k[0] for r in first.results if (k := _key(r)) is not None))
            rows = {r.get("id"): r for r in first.results}
            for number in range(2, -(-first.count // MAX_PAGE_SIZE) + 1):
                yield force
                page = api.list_memories(filters, number, MAX_PAGE_SIZE)
                if page.count != first.count:
                    break
                rows.update((r.get("id"), r) for r in page.results)
            if len(rows) == first.count:
                self.throttle(len(rows))
                return [r for r in rows.values() if (k := _key(r)) is not None and (lo is None or k > lo)]
        raise UnstableListing

    def _window(self, base: Mapping[str, Any], lo: Key | None, hi: datetime | None, span: _Span) -> Steps:
        """Steps returning (rows after `lo` up to the bound actually read, that bound). The bound is
        `hi` (None: open-ended) unless the window held more than one page and was cut short. `span`
        is narrowed at every probe, so a caller that stops early continues from it next time."""
        start = lo[0] if lo is not None else FLOOR
        top = hi
        if span.width is not None and start + span.width < (hi if hi is not None else self._now()):
            top = start + span.width  # else the whole rest, `hi` or open-ended
        while True:
            rows = yield from self._read(base, lo, top)
            if not isinstance(rows, _Over):
                if top is not None:
                    span.width = max(top - start, MIN_SPAN) * 2  # quiet stretches are crossed fast
                return rows, top
            yield False
            end = top if top is not None else self._now()
            if end - start <= 2 * MIN_SPAN:  # one instant, over a page
                return (yield from self._read(base, lo, top, force=True)) or [], top
            top = start + (end - start) / 2
            if span.width is None:
                # The first probe of a walk: its page is a sample of the window, so the stamp below
                # which about half a page lies is a better first guess than halving (and still fits
                # a page when the sample is off by a lot).
                index = int(0.5 * MAX_PAGE_SIZE * len(rows.stamps) / rows.count)
                if index < len(rows.stamps) and start < rows.stamps[index] < end:
                    top = rows.stamps[index]
            span.width = top - start

    def _walk(self, base: Mapping[str, Any], until: datetime | None) -> Iterator[list[Any]]:
        """Windows from the oldest memory up to `until` (None: open-ended), sorted: one list per
        request (empty while a window is being narrowed or paged)."""
        lo: Key | None = None
        span = _Span()
        while True:
            steps = self._window(base, lo, until, span)
            while True:
                try:
                    next(steps)
                except StopIteration as stop:
                    rows, top = stop.value
                    break
                yield []
            rows.sort(key=_sort_key)
            yield rows
            if top == until:
                return
            if rows:
                lo = _sort_key(rows[-1])
            elif top is not None:
                lo = (top, "")

    # ---- reads ---------------------------------------------------------------------------------

    @staticmethod
    def _record(row: Mapping[str, Any]) -> Record | None:
        text, native_id = row.get("memory"), row.get("id")
        if not isinstance(text, str) or not isinstance(native_id, str):
            return None
        scope = {key: v for key, wire in SCOPE_FIELDS if isinstance(v := row.get(wire), str) and v}
        return Record(native_id, text, None, row.get("updated_at"), None, scope, _expiry(row))

    def _observe(self, rows: list[Any], observation: ObservationMode) -> list[Observation]:
        return [self.observe_record(r, observation) for row in rows if (r := self._record(row)) is not None]

    def discover(self) -> list[ScopeInfo]:
        """One scope per entity (user, agent, app, run) of the project."""
        seen: dict[tuple[str, str], None] = {}
        for number in range(1, MAX_ENTITY_PAGES + 1):
            page = self._api().entities(number)
            before = len(seen)
            for entity in page.results:
                key, name = ENTITY_KEYS.get(entity.get("type")), entity.get("name")  # type: ignore[arg-type]
                if key is not None and isinstance(name, str) and name:
                    seen[(key, name)] = None
            if not page.has_next or len(seen) == before:
                break
        return [ScopeInfo({key: name}) for key, name in seen]

    def snapshot(self, scope: ScopeInfo) -> Iterator[Observation]:
        base = {"AND": [EVERYTHING, *({k: v} for k, v in scope.native.items())]}
        for rows in self._walk(base, None):
            yield from self._observe(rows, "snapshot")

    def snapshot_all(self) -> Iterator[Observation]:
        for rows in self._walk(EVERYTHING, None):
            yield from self._observe(rows, "snapshot")

    def start_cursor(self) -> str:
        self._api()  # fail here, not after the snapshot, when the key or project is wrong
        return _cursor((self._bound(), ""))

    def changes(self, cursor: str | None) -> ChangeBatch:
        last = _parse_cursor(cursor)
        bound = self._bound()
        if last is not None and last[0] >= bound:
            return ChangeBatch([], str(cursor), [], False)
        if self._poll_span is None:
            self._poll_span = _Span()
        steps = self._window(EVERYTHING, last, bound, self._poll_span)
        deadline = _monotonic() + CHANGES_BUDGET_S
        while True:
            try:
                forced = next(steps)
            except StopIteration as stop:
                rows, top = stop.value
                break
            if not forced and _monotonic() >= deadline:  # narrowing a large backlog: call again at once
                steps.close()
                return ChangeBatch([], str(cursor) if cursor is not None else _cursor((FLOOR, "")), [], True)
        rows.sort(key=_sort_key)
        if rows:
            nxt: Key | None = _sort_key(rows[-1])
        elif top is not None and top != bound:
            nxt = (top, "")
        else:
            nxt = last
        next_cursor = _cursor(nxt) if nxt is not None else _cursor((FLOOR, ""))
        return ChangeBatch(self._observe(rows, "poll"), next_cursor, [], top != bound)

    def get(self, native_id: str) -> Record | None:
        """The memory, or None only when Mem0 answers "Memory not found!" or the id is not a Mem0 id
        (a UUID; never sent). Any other failure raises."""
        if not self._valid_id(native_id):
            return None
        row = self._api().get_memory(native_id)
        return self._record(row) if row is not None else None

    def get_version(self, native_id: str, ref: str) -> Record | None:
        """The version a history row (`ref` = its id) wrote: its new text and scope. None for a DELETE
        row or an unknown ref."""
        for row in self._api().history(native_id):
            if row.get("id") != ref or row.get("memory_id") not in (None, native_id):
                continue
            text = row.get("new_memory")
            if row.get("event") == "DELETE" or not isinstance(text, str):
                return None
            scope = {key: v for key, wire in SCOPE_FIELDS if isinstance(v := row.get(wire), str) and v}
            return Record(native_id, text, ref, row.get("updated_at") or row.get("created_at"), None, scope)
        return None

    def find_version(self, native_id: str, match: Callable[[str], bool]) -> Record | None:
        """The newest text this memory held in its history (one call) that `match` accepts: each
        row's new_memory, then its old_memory, rows newest first. None when nothing matches (also
        when hosted history kept nothing after a delete: plan-export contract, open point 2)."""
        # 404, [] or rows without text all read as "not there" (text_unavailable), never an error: what
        # hosted history keeps after a delete is unverified (the Mem0 Platform Worker, Dec 20).
        rows = [
            r
            for r in self._api().history(native_id, missing_ok=True)
            if r.get("memory_id") in (None, native_id)
        ]
        # Newest first on (created_at, updated_at): OSS Mem0 gives every row of a memory the memory's
        # created_at and moves only updated_at; hosted is assumed to mirror it. Unparsed stamps sort last.
        rows.sort(
            key=lambda r: (_sort_stamp(r.get("created_at")), _sort_stamp(r.get("updated_at"))), reverse=True
        )
        for row in rows:
            for text in (row.get("new_memory"), row.get("old_memory")):
                if isinstance(text, str) and text and match(text):
                    scope = {
                        key: v for key, wire in SCOPE_FIELDS if isinstance(v := row.get(wire), str) and v
                    }
                    return Record(
                        native_id, text, None, row.get("updated_at") or row.get("created_at"), None, scope
                    )
        return None

    # ---- reconcile (design 10.5) ----------------------------------------------------------------

    def reconcile(self, known: Mapping[str, str], cursor: str | None = None) -> Iterator[Observation | Pause]:
        started = datetime.now(timezone.utc)
        valid = {h: v for h, v in known.items() if isinstance(v, str) and self._native_hash(v) == h}
        observed = {v for v in known.values() if isinstance(v, str)}
        position = _parse_cursor(cursor)
        recent = self._bound() - timedelta(seconds=RECENT_S)
        seen: set[str] = set()
        rows_seen = missed = 0
        absent: list[str] = []
        try:
            for rows in self._walk(EVERYTHING, None):
                send = []
                for row in rows:
                    nid = row["id"]
                    if nid in seen:
                        continue  # updated during the pass and read again in a later window
                    h = self._native_hash(nid)
                    if h is not None:
                        seen.add(h)
                    seen.add(nid)
                    rows_seen += 1
                    if h is None or h not in valid:
                        send.append(row)
                        key = _key(row)
                        passed = key is not None and (key <= position if position else key[0] <= recent)
                        if nid not in observed and passed:
                            missed += 1
                yield from self._observe(send, "reconcile")
                yield PAUSE
            absent = [v for h, v in valid.items() if h not in seen]
            confirmed = yield from self._confirm_absent(absent)
        except Exception as exc:
            yield self.builder.reconcile_done(
                started_at=started, ended_at=datetime.now(timezone.utc), seen=rows_seen, absent=0, error=exc
            )
            raise
        for value in confirmed:
            yield self.builder.record_absent(value, observation="reconcile")
        ended = datetime.now(timezone.utc)
        if missed:
            yield self.builder.gap("poll_window", count_exact=missed, time_to=ended)
        yield self.builder.reconcile_done(
            started_at=started, ended_at=ended, seen=rows_seen, absent=len(confirmed)
        )

    def _before_absence(self) -> None:
        # Fresh, not the cached start-up check: ProjectMismatch / AuthFailed raise, so no absence.
        self._api().confirm_project(str(self.config["project_id"]))

    def _confirm_absent(self, candidates: list[str]) -> Generator[Observation | Pause, None, list[str]]:
        """Generator returning the candidates that are really gone: each sampled one answered "not
        found"; the unsampled rest only if all sampled ones did. A sampled id that is still there is
        sent as version.observed, and ListingIncomplete is raised after the checks. PAUSE follows
        every request."""
        candidates = [v for v in candidates if self._valid_id(v)]  # anything else cannot be checked: kept
        if not candidates:
            return []
        api = self._api()
        self._before_absence()  # a key changed mid-run answers "not found" for every id
        yield PAUSE
        sample = set(random.sample(candidates, min(VERIFY_MAX, len(candidates))))
        gone: list[str] = []
        present = pending = 0
        now = self._now()
        for value in sample:
            row = api.get_memory(value)
            if row is None:
                gone.append(value)
                yield PAUSE
                continue
            # Its expires_at goes first, so the control plane can read an absence as an expiry.
            yield from self._observe([row], "reconcile")
            expired = _expired(row, now)
            if expired:
                gone.append(value)  # hidden from the listing because Mem0 expired it
            elif expired is None:
                pending += 1  # a date-only expiry that may or may not have passed: next pass decides
            else:
                present += 1
            yield PAUSE
        if present:
            raise ListingIncomplete
        if pending:
            return gone  # the listing may be missing rows: the unsampled rest waits for the next pass
        return gone + [v for v in candidates if v not in sample]

    @staticmethod
    def _valid_id(value: str) -> bool:
        try:
            uuid.UUID(value)
            return True
        except ValueError:
            return False

    def _native_hash(self, value: str) -> str | None:
        try:
            return self.builder.native(value)["h"]
        except ValueError:
            return None

    def close(self) -> None:
        self._client = None
        self._confirmed = False
        self._poll_span = None
