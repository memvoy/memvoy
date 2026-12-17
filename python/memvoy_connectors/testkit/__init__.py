"""Connector contract test kit (design 10.1): the same tests run against every connector.

In a pytest module, subclass `ConnectorContract`, implement `make_harness()` (a `Harness` that writes to
a real store with writer credentials and builds the connector with read-only ones) and, ideally,
`validate()` (check an event against schemas/v1). `FakeConnector` and `FakeHarness` are an in-memory
store that passes the kit; they also serve as the reference implementation.
"""

from __future__ import annotations

import contextlib
import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import asdict

import orjson

from memvoy._keys import Hasher

from .. import register
from ..contract import PAUSE, Capabilities, ChangeBatch, Connector, Observation, Record, ScopeInfo, Throttle
from ..emitter import Builder

CANARY = "Memvoy canary 7f3a91: the heron counts every lantern on the pier."
MAX_PAGES = 10_000


class Harness(ABC):
    """Drives one store for the contract tests."""

    hasher: Hasher
    scopes: list[Mapping[str, str]]  # two distinct scopes the store supports, as discover() reports them
    read_only_errors: tuple[type[BaseException], ...]  # how the store refuses a read-only write
    # Loggers of the store client that write() uses (e.g. "mem0", which logs memory text): the
    # writer's records, not the connector's, so the canary test leaves them out.
    writer_loggers: tuple[str, ...] = ()

    @abstractmethod
    def connector(self, throttle: Throttle | None = None) -> Connector:
        """A new connector instance with read-only credentials."""

    @abstractmethod
    def write(self, text: str, scope: Mapping[str, str]) -> str:
        """Add a memory with writer credentials; returns its native id."""

    @abstractmethod
    def update(self, native_id: str, text: str) -> None: ...

    @abstractmethod
    def delete(self, native_id: str) -> None: ...

    @abstractmethod
    def write_with_read_credentials(self) -> None:
        """Try to write with the connector's read-only credential. Must raise."""

    def memory_text(self, native_id: str, written: str) -> str:
        """The text the store keeps for a memory written as `written` (git: the section, heading
        included); what content hashes and get() are compared with."""
        return written

    def settle(self) -> None:  # noqa: B027 - optional hook, empty by default
        """Wait until earlier writes are visible to changes() (e.g. timestamp resolution)."""

    def deletes(
        self, connector: Connector, cursor: str | None, known: Mapping[str, str]
    ) -> list[Observation]:
        """Delete detection: changes() where the store reports deletes, reconcile() where it does not."""
        if connector.capabilities().change_detection == "poll_updated_at":
            return reconcile_observations(connector, known)
        return drain(connector, cursor)[0]

    def close(self) -> None:  # noqa: B027 - optional hook, empty by default
        """Release the store and anything the harness started."""


def reconcile_observations(connector: Connector, known: Mapping[str, str]) -> list[Observation]:
    """What reconcile() sends: its Observations, without the PAUSE points between pages. Anything
    else it yields (None too) fails the contract."""
    out: list[Observation] = []
    for item in connector.reconcile(known):
        if item is PAUSE:
            continue
        assert isinstance(item, Observation), (
            f"reconcile yielded {type(item).__name__}, not an Observation or PAUSE"
        )
        out.append(item)
    return out


def drain(connector: Connector, cursor: str | None) -> tuple[list[Observation], str | None]:
    """All observations and gaps from changes() until `more` is False, and the last cursor."""
    out: list[Observation] = []
    for _ in range(MAX_PAGES):
        batch = connector.changes(cursor)
        out += batch.observations + batch.gaps
        cursor = batch.next_cursor
        if not batch.more:
            return out, cursor
    raise AssertionError("changes() kept returning more=True")


def versions(observations: list[Observation]) -> dict[str, str]:
    """native id -> content hash of the last version.observed for it."""
    return {
        str(o.native_value): str(o.event["content_hash"])
        for o in observations
        if o.kind == "version.observed"
    }


class ConnectorContract(ABC):
    """Mixin of contract tests. Every event a test sees is passed to `validate`."""

    @abstractmethod
    def make_harness(self) -> Harness: ...

    @abstractmethod
    def validate(self, event: Mapping[str, object], schema: str) -> None:
        """Check `event` against schemas/v1 (`schema` is "connector-manifest" or an event kind);
        raise on failure."""

    @contextlib.contextmanager
    def _harness(self) -> Iterator[Harness]:
        harness = self.make_harness()
        try:
            yield harness
        finally:
            harness.close()

    def _check(self, observations: list[Observation]) -> list[Observation]:
        for o in observations:
            assert o.event["kind"] == o.kind and "seq" not in o.event
            assert "producer_ulid" not in o.event  # the host's emitter adds it to gaps
            orjson.dumps(o.event)
            self.validate(o.event, o.kind)
        return observations

    def _snapshot(self, connector: Connector) -> list[Observation]:
        return self._check([o for scope in connector.discover() for o in connector.snapshot(scope)])

    def test_manifest(self) -> None:
        with self._harness() as h:
            c = h.connector()
            manifest = c.manifest()
            self.validate(manifest, "connector-manifest")
            assert manifest["kind"] == c.kind == c.builder.store["kind"]
            caps = c.capabilities()
            assert isinstance(caps, Capabilities) and manifest["capabilities"]["history"] == caps.history  # type: ignore[index]
            first = self._check(list(c.observe_store()))[0]
            assert first.kind == "store.observed" and first.event["manifest"] == manifest
            copies = c.side_copies()
            if copies is None:
                assert "side_copies" not in manifest
            else:
                names = [s.name for s in copies]
                assert len(set(names)) == len(names), "side copy names must be unique"
                assert manifest["side_copies"] == [asdict(s) for s in copies]

    def test_backfill_lists_memories_written_before_the_connector(self) -> None:
        with self._harness() as h:
            texts = {
                h.write(f"Backfill {i}: {CANARY}", h.scopes[i % 2]): f"Backfill {i}: {CANARY}"
                for i in range(3)
            }
            rows: list[int] = []
            c = h.connector(throttle=rows.append)
            discovered = [dict(s.native) for s in c.discover()]
            assert all(dict(s) in discovered for s in h.scopes)
            seen = self._snapshot(c)
            assert {o.event["observation"] for o in seen} == {"snapshot"}
            assert versions(seen) == {i: h.hasher.content(h.memory_text(i, t)) for i, t in texts.items()}
            assert sum(rows) >= len(texts)

    def test_snapshot_all_reads_each_memory_once(self) -> None:
        with self._harness() as h:
            texts = {h.write(f"Whole store {i}.", h.scopes[i % 2]): f"Whole store {i}." for i in range(3)}
            c = h.connector()
            seen = self._check(list(c.snapshot_all()))
            assert sorted(str(o.native_value) for o in seen) == sorted(texts)
            assert versions(seen) == {i: h.hasher.content(h.memory_text(i, t)) for i, t in texts.items()}
            assert {o.event["observation"] for o in seen} == {"snapshot"}

    def test_change_detection(self) -> None:
        with self._harness() as h:
            old = h.write("Change detection: first version of the old memory.", h.scopes[0])
            c = h.connector()
            cursor: str | None = c.start_cursor()
            h.settle()
            new = h.write("Change detection: a brand new memory.", h.scopes[1])
            h.update(old, "Change detection: second version of the old memory.")
            h.settle()
            seen, cursor = drain(c, cursor)
            self._check(seen)
            assert versions(seen) == {
                new: h.hasher.content(h.memory_text(new, "Change detection: a brand new memory.")),
                old: h.hasher.content(
                    h.memory_text(old, "Change detection: second version of the old memory.")
                ),
            }
            observed = [o for o in seen if o.kind == "version.observed"]
            assert len(observed) == 2 and {o.event["observation"] for o in observed} <= {"poll", "stream"}
            again, _ = drain(c, cursor)
            assert versions(again) == {}

    def test_delete_detection(self) -> None:
        with self._harness() as h:
            gone = h.write("Delete detection: this memory will be deleted.", h.scopes[0])
            kept = h.write("Delete detection: this memory stays.", h.scopes[0])
            c = h.connector()
            known = {str(o.id_hash): str(o.native_value) for o in self._snapshot(c)}
            cursor = c.start_cursor()
            h.delete(gone)
            h.settle()
            absent = [o for o in self._check(h.deletes(c, cursor, known)) if o.kind == "record.absent"]
            assert [o.native_value for o in absent] == [gone]
            assert absent[0].id_hash == h.hasher.native(gone) and kept not in [o.native_value for o in absent]

    def test_read_only_credential_cannot_write(self) -> None:
        with self._harness() as h:
            assert h.read_only_errors, "the harness must name the store's refusal error"
            try:
                h.write_with_read_credentials()
            except h.read_only_errors:
                return
            raise AssertionError("a write with the read-only credential succeeded")

    def test_get_returns_text_and_repr_hides_it(self) -> None:
        with self._harness() as h:
            native_id = h.write(CANARY, h.scopes[0])
            c = h.connector()
            record = c.get(native_id)
            text = h.memory_text(native_id, CANARY)
            assert record is not None and record.text == text and CANARY not in repr(record)
            assert c.get_many([native_id])[native_id].text == text

    def test_no_text_canary_in_events_or_logs(self) -> None:
        with self._harness() as h, _captured_logs(h.writer_loggers) as logs:
            native_id = h.write(CANARY, h.scopes[0])
            other = h.write(f"Second memory. {CANARY}", h.scopes[1])
            c = h.connector()
            events = list(c.observe_store()) + self._snapshot(c)
            seen, cursor = drain(c, None)
            h.update(native_id, f"Updated. {CANARY}")
            h.settle()
            events += seen + drain(c, cursor)[0]
            known = {str(o.id_hash): str(o.native_value) for o in events if o.kind == "version.observed"}
            h.delete(other)
            h.settle()
            events += h.deletes(c, cursor, known)
            logging.getLogger(__name__).debug("record %r", c.get(native_id))
            wire = b"\n".join(orjson.dumps(o.event) for o in self._check(events))
            for needle in (CANARY, "heron counts every lantern"):
                assert needle.encode() not in wire and not any(needle in line for line in logs)


@contextlib.contextmanager
def _captured_logs(skip: tuple[str, ...] = ()) -> Iterator[list[str]]:
    lines: list[str] = []

    class _Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            if not any(record.name == name or record.name.startswith(name + ".") for name in skip):
                lines.append(self.format(record))

    root, handler = logging.getLogger(), _Keep(logging.DEBUG)
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield lines
    finally:
        root.removeHandler(handler)
        root.setLevel(level)


class FakeStore:
    """In-memory store with a change log; writes need the "rw" credential."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[str, dict[str, str], int]] = {}
        self.log: list[tuple[str, str]] = []  # (op, native id)

    def put(self, native_id: str, text: str, scope: Mapping[str, str], credential: str) -> None:
        if credential != "rw":
            raise PermissionError("read-only credential")
        self.rows[native_id] = (text, dict(scope), len(self.log))
        self.log.append(("put", native_id))

    def delete(self, native_id: str, credential: str) -> None:
        if credential != "rw":
            raise PermissionError("read-only credential")
        del self.rows[native_id]
        self.log.append(("del", native_id))


@register
class FakeConnector(Connector):
    name = "fake"
    kind = "mem0"
    backend = "fake"
    store_lib = "memvoy-testkit"
    credentials_read = "fake read-only token"
    limits = {"poll_interval_s": 1, "max_rows_per_s": 1000}
    page = 2  # small pages, so `more` is exercised

    @property
    def store(self) -> FakeStore:
        store = self.config["store"]
        assert isinstance(store, FakeStore)
        return store

    def make_builder(self) -> Builder:
        name = str(self.config.get("collection", "memories"))
        return Builder(
            self.hasher, "mem0", f"fake:{self.hasher.host_exact('fake')}:{self.hasher.native(name)}"
        )

    def capabilities(self) -> Capabilities:
        return Capabilities("none", "stream", False, False, False, False, False, False)

    def discover(self) -> list[ScopeInfo]:
        scopes = [scope for _, scope, _ in self.store.rows.values()]
        unique = {tuple(sorted(s.items())): s for s in scopes}
        return [ScopeInfo(s, sum(1 for x in scopes if x == s)) for s in unique.values()]

    def _record(self, native_id: str) -> Record | None:
        row = self.store.rows.get(native_id)
        if row is None:
            return None
        return Record(native_id, row[0], None, "2026-01-01T00:00:00+00:00", "author@example.invalid", row[1])

    def snapshot(self, scope: ScopeInfo) -> Iterator[Observation]:
        for native_id in sorted(self.store.rows):
            record = self._record(native_id)
            if record is not None and dict(record.scope) == dict(scope.native):
                self.throttle(1)
                yield self.builder.version_observed(
                    record, observation="snapshot", precision="exact", history="none"
                )

    def start_cursor(self) -> str:
        return f"s:{len(self.store.log)}"

    def changes(self, cursor: str | None) -> ChangeBatch:
        start = int(cursor[2:]) if cursor else 0
        entries = self.store.log[start : start + self.page]
        out: list[Observation] = []
        for op, native_id in entries:
            record = self._record(native_id)
            if op == "del":
                out.append(self.builder.record_absent(native_id, observation="stream"))
            elif record is not None:
                out.append(
                    self.builder.version_observed(
                        record, observation="stream", precision="exact", history="none"
                    )
                )
        end = start + len(entries)
        return ChangeBatch(out, f"s:{end}", [], end < len(self.store.log))

    def get(self, native_id: str) -> Record | None:
        return self._record(native_id)

    def write_attempt(self) -> None:
        self.store.put("ro-write", "x", {}, self._credentials["token"])


class FakeHarness(Harness):
    def __init__(self, hasher: Hasher) -> None:
        self.hasher = hasher
        self.store = FakeStore()
        self.scopes = [{"user_id": "alpha"}, {"user_id": "beta"}]
        self.read_only_errors = (PermissionError,)

    def connector(self, throttle: Throttle | None = None) -> FakeConnector:
        return FakeConnector({"store": self.store}, {"token": "ro"}, self.hasher, throttle)

    def write(self, text: str, scope: Mapping[str, str]) -> str:
        native_id = f"m{len(self.store.log):04d}"
        self.store.put(native_id, text, scope, "rw")
        return native_id

    def update(self, native_id: str, text: str) -> None:
        self.store.put(native_id, text, self.store.rows[native_id][1], "rw")

    def delete(self, native_id: str) -> None:
        self.store.delete(native_id, "rw")

    def write_with_read_credentials(self) -> None:
        self.connector().write_attempt()
