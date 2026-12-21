"""Connector contract (design 10.1, 10.2).

A connector reads one store with read-only credentials and returns built observations; it never emits
and keeps no state. The data-plane host runs every call with a timeout, emits the observations through
its `Emitter`, and persists cursors and known ids only after the collector accepted them, so a hung call
that is abandoned can never reach the ledger or the state file. Memvoy never writes to a store
(DECISIONS 2026-12-18): a rollback or erasure is exported for the customer to run (`memvoy_export`) and
proven by reading (`get`, and probes such as `mem0_probe`). tests/test_no_writes.py checks it.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, ClassVar, Literal, final

from memvoy._keys import Hasher

if TYPE_CHECKING:
    from .emitter import Builder

History = Literal["full", "partial", "none"]
ChangeDetection = Literal["stream", "poll_updated_at", "poll_diff", "git"]
ObservationMode = Literal["poll", "snapshot", "stream", "reconcile"]
Precision = Literal["exact", "coarse"]


@dataclass(frozen=True)
class Capabilities:
    history: History
    change_detection: ChangeDetection
    read_events: bool  # the store itself logs reads (rare)
    history_purge: bool  # the store's own delete also purges its history rows
    native_versions: bool  # the store has version ids (git sha, graph uuid)
    multi_get: bool  # get_many() batching for the Content API
    # Whether the read credential could write to the store, though Memvoy never writes with it (the
    # platform shows a standing notice with the one-line fix). None = not known yet or not checkable:
    # left out of the manifest.
    credential_can_write: bool | None = None


@dataclass(frozen=True)
class SideCopy:
    """A place outside the main store where the store keeps a copy of memory content or ids (Mem0's
    entity index, its history and message tables). Deletion (F16) lists every side copy it did not
    erase and re-check as not verified, so a receipt never claims more than was checked."""

    name: str  # short label, unique per connector: [a-z][a-z0-9_]{0,31}
    readable: bool  # this connector reads it (ids and keyed hashes only)
    checked: bool  # the connector's read-only probe re-checks it after the customer applies a deletion


@dataclass(frozen=True)
class ScopeInfo:
    native: Mapping[str, str] = field(repr=False)  # e.g. {"user_id": "engineering"}; sent as {v, h}
    est_count: int | None = None


class Unknown(Enum):
    """A field the store did not say anything about (as opposed to None: the store said "none")."""

    UNKNOWN = "unknown"


UNKNOWN = Unknown.UNKNOWN
OBSERVE_BATCH = 20  # ids read per step of observe_ids()
OBSERVE_MAX = 200  # ids read per observe_ids() call; the rest are counted in ids_over_cap, not read


@dataclass(frozen=True)
class Record:
    """One memory version as read from the store. Transient: never persisted. Every field is left out
    of repr (and so of str, logs and tracebacks that format the record): text, and values that the
    wire carries only hashed (a personal author) or only in the native table (ids, scope values)."""

    native_id: str = field(repr=False)
    text: str = field(repr=False)
    native_version_ref: str | None = field(default=None, repr=False)
    store_ts: str | None = field(default=None, repr=False)
    store_author: str | None = field(default=None, repr=False)  # personal ones are sent as a keyed hash
    scope: Mapping[str, str] = field(default_factory=dict, repr=False)
    # When the store will expire the memory (a timestamp, or a store value utc_ts reads), None for no
    # expiry, UNKNOWN when the store has no expiry or did not say.
    expires_at: str | None | Unknown = field(default=UNKNOWN, repr=False)


@dataclass(frozen=True)
class Observation:
    """A built wire event (no `seq`; the host's producer assigns it) plus what the host needs to keep
    the known-id set: `id_hash` and `native_value` of the native id, None for events without one."""

    kind: str
    event: dict[str, object] = field(repr=False)
    id_hash: str | None = None
    native_value: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class ChangeBatch:
    observations: list[Observation]  # version.observed / record.absent / store.observed
    next_cursor: str  # opaque (design 10.4)
    gaps: list[Observation] = field(default_factory=list)  # built `gap` events: the connector's own losses
    more: bool = False  # True: call again at once with next_cursor


class CursorInvalid(Exception):
    """Raised by `changes()` when the store can no longer continue from the cursor (its position is gone).
    The host should record gap(checkpoint_lost), drop the cursor and take a fresh snapshot."""


Throttle = Callable[[int], None]


@final
class Pause:
    """The type of PAUSE. There is only one instance; compare with `is`."""

    __slots__ = ()
    _instance: ClassVar[Pause | None] = None

    def __new__(cls) -> Pause:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "PAUSE"

    def __reduce__(self) -> str:
        return "PAUSE"  # a copy or a pickle is the same object


PAUSE = Pause()
"""What `reconcile` yields between pages: a pause point with nothing to send (see `reconcile`)."""


def no_throttle(rows: int) -> None:
    """Default throttle: the host passes a token bucket that blocks until `rows` rows are allowed."""


class Connector(ABC):
    """Read side of one store. Subclasses set the class variables and implement the abstract methods.

    Rules for implementations: no I/O in `__init__` (connect lazily, so the host's per-call timeout
    covers it); every call is synchronous and starts no threads; call `self.throttle(n)` as rows are
    read; text is hashed by `self.builder` and dropped; exceptions may carry store text in their
    message, so the host reports them by class name only.
    """

    name: ClassVar[str]  # registry key, e.g. "mem0_pgvector"
    kind: ClassVar[str]  # store kind on the wire and in the manifest (defs.json store_kind)
    backend: ClassVar[str | None] = None
    connector_version: ClassVar[str] = "0.1.0"
    store_lib: ClassVar[str | None] = None
    credentials_read: ClassVar[str | None] = None  # human-readable access description, never a secret
    limits: ClassVar[Mapping[str, int]] = {}
    ids_over_cap: int = 0  # observe_ids hints over OBSERVE_MAX, not read (the host may report the count)

    def __init__(
        self,
        config: Mapping[str, object],
        ro_credentials: Mapping[str, str],
        hasher: Hasher,
        throttle: Throttle | None = None,
    ) -> None:
        self.config = config
        self._credentials = ro_credentials
        self.hasher = hasher
        self.throttle: Throttle = throttle or no_throttle
        self.builder: Builder = self.make_builder()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name}>"

    @abstractmethod
    def make_builder(self) -> Builder:
        """The observation builder for this store (store.ref is computed from config, without I/O)."""

    @abstractmethod
    def capabilities(self) -> Capabilities: ...

    def side_copies(self) -> Sequence[SideCopy] | None:
        """The store's side copies (no I/O beyond what `capabilities` does). None: the connector does
        not declare any (left out of the manifest); an empty sequence: the store keeps none."""
        return None

    @abstractmethod
    def discover(self) -> Iterable[ScopeInfo]: ...

    @abstractmethod
    def snapshot(self, scope: ScopeInfo) -> Iterator[Observation]:
        """Every current memory of `scope` as version.observed(observation="snapshot")."""

    def snapshot_all(self) -> Iterator[Observation]:
        """Every current memory of the store: the host's fresh snapshot. Override with one pass over
        the store when a per-scope snapshot costs a scan each (pgvector)."""
        for scope in self.discover():
            yield from self.snapshot(scope)

    @abstractmethod
    def start_cursor(self) -> str:
        """The store's current position. A first run takes it before the snapshot, so a write made
        during the snapshot is caught by the first poll (duplicates are absorbed downstream)."""

    @abstractmethod
    def changes(self, cursor: str | None) -> ChangeBatch:
        """Changes after `cursor` (None: from the start of what the store can tell)."""

    @abstractmethod
    def get(self, native_id: str) -> Record | None:
        """Current version of one memory, for the Content API. None only when the store says the
        memory does not exist, or the id is not valid for this store; any other failure raises."""

    def get_many(self, native_ids: list[str]) -> dict[str, Record]:
        """Current versions of the ids the store has. An id is left out only when the store says it
        is gone, or when it is not valid for this store (one such id never fails the batch); any
        other failure raises (observe_ids turns a left-out known id into a delete)."""
        out: dict[str, Record] = {}
        for native_id in native_ids:
            record = self.get(native_id)
            if record is not None:
                out[native_id] = record
        return out

    def get_version(self, native_id: str, ref: str) -> Record | None:
        """An older version (15a, F5); None when the store keeps no such version."""
        return None

    def find_version(self, native_id: str, match: Callable[[str], bool]) -> Record | None:
        """The newest older version of `native_id` whose text `match` accepts, for a store that names
        no version ref (plan export: the caller matches a keyed hash, so the connector never sees a key);
        None when there is none or the store keeps no history (plan-export contract)."""
        return None

    def list_ids(self, scope: ScopeInfo) -> Iterator[str]:
        """Native ids of `scope`, for reconcile."""
        raise NotImplementedError

    def reconcile(self, known: Mapping[str, str], cursor: str | None = None) -> Iterator[Observation | Pause]:
        """record.absent for known ids (id hash -> native value) missing from the store, missed
        version.observed, then reconcile.done (design 10.5). `cursor` is the committed poll cursor from
        the same state as `known`, when the host has one: it tells missed rows from a backlog.

        Yield PAUSE after each page read, after that page's observations. It is a pause point with
        nothing to send: no single next() then reads more than one page (the host times each call),
        and the host can poll between pages. Optional: a connector that reads its store in one call
        never needs it. Yield only Observation or PAUSE: anything else (None too) is a contract
        error the host reports. Hosts skip PAUSE; an emitter refuses it.

        The generator stays suspended across those polls, on the same instance and connection. So
        across a yield hold no transaction, server-side or named cursor, or lock: make each page a
        self-contained keyset query (WHERE id > last ORDER BY id LIMIT n) that commits or closes
        before it yields. Otherwise the polls run inside the reconcile's transaction (a stale
        snapshot, idle in transaction for minutes on the customer's database) or block on it.

        `known` and `cursor` are taken when the pass starts, and it works from them to the end. An
        id a poll adds during the pass may be sent again as version.observed, and a delete already
        reported may be reported absent again. Both are expected and harmless (version ids
        deduplicate; the control plane folds repeated absences): do not track the polls' changes."""
        raise NotImplementedError

    def observe_ids(
        self, native_ids: Iterable[str], known: Mapping[str, str]
    ) -> Iterator[Observation | Pause]:
        """Read these ids now, because a store event named them (e.g. a Mem0 webhook): version.observed
        (observation "stream") for each id the store has, record.absent for each id of `known` (id
        hash -> native value, hash under this connector's key) it does not have. Ids neither found nor
        known are skipped. Reads through get_many, OBSERVE_BATCH ids at a time (one at a time when the
        connector has no multi_get, so one step is one request), with PAUSE after each batch; a
        failing get_many raises and sends nothing for its batch. Before the call's first
        record.absent it runs _before_absence() once, between PAUSEs: a check there that raises sends no
        absence.

        The ids come from an unauthenticated hint, so nothing is believed without the read, and one
        call reads at most OBSERVE_MAX ids: the rest are added to `ids_over_cap`, not read. An id that
        is not a valid native value never reaches the store."""
        ids: list[str] = []
        hashes: dict[str, str] = {}
        for value in dict.fromkeys(i for i in native_ids if isinstance(i, str)):
            try:
                hashes[value] = self.builder.native(value)["h"]
            except ValueError:
                continue
            ids.append(value)
        if len(ids) > OBSERVE_MAX:
            self.ids_over_cap += len(ids) - OBSERVE_MAX
            ids = ids[:OBSERVE_MAX]
        step = OBSERVE_BATCH if self.capabilities().multi_get else 1
        checked = False
        for start in range(0, len(ids), step):
            chunk = ids[start : start + step]
            found = self.get_many(chunk)
            absent = [n for n in chunk if n not in found and known.get(hashes[n]) == n]
            if absent and not checked:
                yield PAUSE  # the check is a request of its own: its own step
                self._before_absence()
                checked = True
                yield PAUSE
            for native_id in chunk:
                record = found.get(native_id)
                if record is not None:
                    yield self.observe_record(record, "stream")
                elif native_id in absent:
                    yield self.builder.record_absent(native_id, observation="stream")
            yield PAUSE

    def _before_absence(self) -> None:
        """Runs once per observe_ids call before it trusts a "not found": re-check, fresh, that the
        credentials still reach this store (a key moved to another project answers "not found" for
        every id). Raise to send no absence. No-op by default."""
        return None

    def observe_record(self, record: Record, observation: ObservationMode) -> Observation:
        """version.observed for a record read now (coarse: versions in between may be missed)."""
        return self.builder.version_observed(
            record, observation=observation, precision="coarse", history=self.capabilities().history
        )

    def observe_store(self) -> Iterator[Observation]:
        """store.observed for the store (with the manifest), then one per discovered scope."""
        yield self.builder.store_observed(manifest=self.manifest())
        for scope in self.discover():
            yield self.builder.store_observed(scope)

    def manifest(self) -> dict[str, object]:
        """Capability manifest (design 10.2; schemas/v1/connector-manifest.json)."""
        out: dict[str, object] = {"kind": self.kind, "connector_version": self.connector_version}
        if self.store_lib is not None:
            out["store_lib"] = self.store_lib
        if self.backend is not None:
            out["backend"] = self.backend
        out["capabilities"] = {k: v for k, v in asdict(self.capabilities()).items() if v is not None}
        copies = self.side_copies()
        if copies is not None:
            out["side_copies"] = [asdict(c) for c in copies]
        if self.credentials_read is not None:
            out["credentials"] = {"read": self.credentials_read}
        if self.limits:
            out["limits"] = dict(self.limits)
        return out

    def close(self) -> None:  # noqa: B027 - optional hook, empty by default
        """Release connections; best effort, called by the host on stop and restart."""
