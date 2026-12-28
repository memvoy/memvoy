"""Mem0 pgvector connector (issue #57, design 10.3, 10.4) against Postgres 16 + pgvector.

Memories are written with plain Mem0 (a fake embedder, `infer=False`, so no LLM). Set
MEMVOY_TEST_PGVECTOR to a superuser DSN of a disposable pgvector database to run these tests, e.g.
`docker run -d -e POSTGRES_PASSWORD=admin -p 127.0.0.1:55440:5432 pgvector/pgvector:pg16` and
`postgresql://postgres:admin@127.0.0.1:55440/postgres`. CI runs them against a service container.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import uuid
from collections.abc import Iterator, Mapping
from typing import Any

import orjson
import pytest
from test_connectors_contract import check
from test_sdk_mem0 import HASHER, producer  # noqa: F401 - `producer` is a fixture

import memvoy_connectors
from memvoy_connectors import PAUSE, Connector, Observation, Throttle
from memvoy_connectors import mem0_pgvector as pgc
from memvoy_connectors.testkit import CANARY, ConnectorContract, Harness, drain

DSN = os.environ.get("MEMVOY_TEST_PGVECTOR", "")
pytestmark = pytest.mark.skipif(not DSN, reason="MEMVOY_TEST_PGVECTOR is not set")
if DSN:
    import mem0  # type: ignore[import-untyped]
    import mem0.memory.main
    import mem0.memory.telemetry
    import psycopg
    from mem0.utils import factory
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

RO_USER, RO_PASSWORD = "memvoy_ro", "memvoy-ro-test-only"
DIMS = 8


class FakeEmbedder:
    def embed(self, text: str, memory_action: str | None = None) -> list[float]:
        return [b / 255 for b in hashlib.sha256(text.encode()).digest()[:DIMS]]


@pytest.fixture(scope="module", autouse=True)
def read_only_role() -> None:
    """The design 10.3 role: SELECT only, and every transaction read-only."""
    with psycopg.connect(DSN, autocommit=True) as conn:
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [RO_USER]).fetchone() is None:
            conn.execute(f"CREATE ROLE {RO_USER} LOGIN PASSWORD '{RO_PASSWORD}'")
        dbname = conninfo_to_dict(DSN).get("dbname") or "postgres"
        conn.execute(f'GRANT CONNECT ON DATABASE "{dbname}" TO {RO_USER}')
        conn.execute(f"GRANT USAGE ON SCHEMA public TO {RO_USER}")
        conn.execute(f"ALTER ROLE {RO_USER} SET default_transaction_read_only = on")


@pytest.fixture(autouse=True)
def quiet_mem0(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mem0.memory.main, "MEM0_TELEMETRY", False)
    monkeypatch.setattr(mem0.memory.telemetry, "MEM0_TELEMETRY", False)
    monkeypatch.setattr(factory.EmbedderFactory, "create", classmethod(lambda cls, *a, **k: FakeEmbedder()))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-used")  # the LLM client is built, never called


class PgHarness(Harness):
    def __init__(self, history: str, memory_cls: Any = None) -> None:
        self.history = history
        self.hasher = HASHER
        self.scopes = [{"user_id": "alpha"}, {"user_id": "beta"}]
        self.read_only_errors = (psycopg.errors.ReadOnlySqlTransaction,)
        self.writer_loggers = ("mem0",)  # Mem0 logs the text it writes
        self.table = f"mv_{uuid.uuid4().hex[:12]}"
        parts = conninfo_to_dict(DSN)
        self.address = {
            "host": parts.get("host") or "localhost",
            "port": int(parts.get("port") or 5432),
            "dbname": parts.get("dbname") or "postgres",
            "user": parts.get("user") or "postgres",
            "collection_name": self.table,
        }
        config = {
            "vector_store": {
                "provider": "pgvector",
                "config": dict(self.address, password=parts.get("password"), embedding_model_dims=DIMS),
            },
            "history_db_path": history,
        }
        self.memory = (memory_cls or mem0.Memory).from_config(config)
        self.memory.vector_store.create_col()
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"GRANT SELECT ON {self.table} TO {RO_USER}")
        self.ro_dsn = make_conninfo(DSN, user=RO_USER, password=RO_PASSWORD)
        self._connectors: list[Connector] = []

    def connector(self, throttle: Throttle | None = None, **config: object) -> pgc.Mem0PgvectorConnector:
        c = memvoy_connectors.load("mem0_pgvector")(
            {**self.address, "poll_lag_s": 0, "history_db_path": self.history, **config},
            {"conninfo": self.ro_dsn},
            self.hasher,
            throttle,
        )
        assert isinstance(c, pgc.Mem0PgvectorConnector)
        self._connectors.append(c)
        return c

    def write(self, text: str, scope: Mapping[str, str]) -> str:
        result = self.memory.add(text, infer=False, **scope)
        return str(result["results"][0]["id"])

    def update(self, native_id: str, text: str) -> None:
        self.memory.update(native_id, text)

    def delete(self, native_id: str) -> None:
        self.memory.delete(native_id)

    def write_with_read_credentials(self) -> None:
        with psycopg.connect(self.ro_dsn, autocommit=True) as conn:
            conn.execute(f"INSERT INTO {self.table} (id, payload) VALUES (gen_random_uuid(), '{{}}')")

    def admin(self, query: str, params: list[object] | None = None) -> None:
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(query.replace("{table}", self.table), params)  # type: ignore[arg-type]

    def close(self) -> None:
        for c in self._connectors:
            c.close()
        self.memory.vector_store.connection_pool.close()
        if self.memory._entity_store is not None:  # made on first use (an update, or a G2 test)
            self.memory._entity_store.connection_pool.close()
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {self.table}")
            conn.execute(f"DROP TABLE IF EXISTS {self.table}_entities")


@pytest.fixture
def harness(tmp_path) -> Iterator[PgHarness]:
    h = PgHarness(str(tmp_path / "history.db"))
    try:
        yield h
    finally:
        h.close()


class TestMem0PgvectorContract(ConnectorContract):
    @pytest.fixture(autouse=True)
    def _tmp(self, tmp_path) -> None:
        self.tmp = tmp_path

    def make_harness(self) -> Harness:
        return PgHarness(str(self.tmp / "history.db"))

    def validate(self, event: Mapping[str, object], schema: str) -> None:
        check(event, schema)


def snapshot(c: Connector) -> list[Observation]:
    out = [o for scope in c.discover() for o in c.snapshot(scope)]
    for o in out:
        check(o.event, o.kind)
    return out


def test_connector_hashes_equal_the_sdk_write(tmp_path, producer):  # noqa: F811 - fixture
    """Criterion 9 with the SDK in the loop: store.ref, native_id and content_hash join."""
    from memvoy.mem0 import Memory

    h = PgHarness(str(tmp_path / "history.db"), memory_cls=Memory)
    try:
        text = f"The SDK and the connector agree. {CANARY}"
        native_id = h.write(text, {"user_id": "alpha", "agent_id": "planner"})
        write = next(e for e in producer.events if e["kind"] == "memory.write")
        c = h.connector()
        cursor = c.start_cursor()
        (seen,) = snapshot(c)
        assert seen.event["store"] == write["store"]
        assert (
            seen.event["native_id"]
            == write["outputs"][0]["native_id"]
            == {"v": native_id, "h": HASHER.native(native_id)}
        )
        assert seen.event["content_hash"] == write["outputs"][0]["content_hash"]
        assert seen.event["scope"] == write["scope"]

        h.update(native_id, f"The SDK and the connector still agree. {CANARY}")
        update = [e for e in producer.events if e["kind"] == "memory.write"][-1]
        (polled,) = drain(c, cursor)[0]
        assert polled.event["native_id"] == update["outputs"][0]["native_id"]
        assert polled.event["content_hash"] == update["outputs"][0]["content_hash"]
        assert polled.event["observation"] == "poll" and polled.event["precision"] == "coarse"
    finally:
        h.close()


def test_mem0_md5_hash_never_appears(harness):
    """PC-17: Mem0's unkeyed md5 `hash` of the text is never read into an event or a record."""
    text = f"PC-17 probe. {CANARY}"
    native_id = harness.write(text, {"user_id": "alpha"})
    c = harness.connector()
    events = list(c.observe_store()) + snapshot(c) + drain(c, None)[0]
    record = c.get(native_id)
    md5 = hashlib.md5(text.encode()).hexdigest()
    with psycopg.connect(DSN) as conn:
        stored = conn.execute(f"SELECT payload->>'hash' FROM {harness.table}").fetchone()
    assert stored == (md5,)  # Mem0 keeps it in the table
    wire = b"\n".join(orjson.dumps(o.event) for o in events)
    assert md5.encode() not in wire and md5 not in repr(record)
    assert record is not None and md5 not in [str(v) for v in vars(record).values()]


def test_paged_changes_with_equal_timestamps_read_every_row_once(harness, monkeypatch):
    monkeypatch.setattr(pgc, "PAGE", 2)
    c = harness.connector()
    assert c.start_cursor() == "u:|"
    assert c.changes("u:|") == c.changes(None) and c.changes("u:|").next_cursor == "u:|"
    ids = [harness.write(f"Paging {i}.", {"user_id": "alpha"}) for i in range(5)]
    harness.admin(  # three rows share one updated_at: the id breaks the tie
        "UPDATE {table} SET payload = jsonb_set(payload, '{updated_at}', '\"2026-12-15T10:00:00+00:00\"') "
        "WHERE id = ANY(%s::uuid[])",
        [ids[1:4]],
    )
    pages: list[bool] = []
    cursor = None
    seen: list[str] = []
    while True:
        batch = c.changes(cursor)
        pages.append(batch.more)
        seen += [str(o.native_value) for o in batch.observations]
        cursor = batch.next_cursor
        if not batch.more:
            break
    assert sorted(seen) == sorted(ids) and len(seen) == 5 and pages == [True, True, False]
    assert sorted(seen[:3]) == sorted(ids[1:4])  # the backdated rows come first
    assert c.changes(cursor).observations == [] and c.changes(cursor).next_cursor == cursor
    assert cursor == c.start_cursor()
    rows: list[int] = []
    c2 = harness.connector(throttle=rows.append)
    assert sorted(str(o.native_value) for o in snapshot(c2)) == sorted(ids)
    assert rows == [1, 2, 2, 1]  # discover (one scope), then pages
    rows.clear()
    assert sorted(str(o.native_value) for o in c2.snapshot_all()) == sorted(ids)
    assert rows == [2, 2, 1]  # one keyset pass over the table, no discover


def test_cursor_after_backdated_row_and_bad_cursors(harness):
    c = harness.connector()
    first = harness.write("Cursor one.", {"user_id": "alpha"})
    cursor = c.start_cursor()
    assert cursor.startswith("u:") and cursor.endswith(f"|{first}")
    second = harness.write("Cursor two.", {"user_id": "alpha"})
    assert [o.native_value for o in c.changes(cursor).observations] == [second]
    assert {o.native_value for o in c.changes(None).observations} == {first, second}
    for bad in ("s:12", "u:2026-12-15T10:00:00+00:00|not-a-uuid", "u:no-separator"):
        with pytest.raises(ValueError, match="^not a mem0_pgvector cursor$"):
            c.changes(bad)


def test_scopes_partition_the_table(harness):
    combos = [{"user_id": "alpha"}, {"user_id": "alpha", "agent_id": "planner"}, {"agent_id": "planner"}]
    ids = {harness.write(f"Scope {i}.", scope): scope for i, scope in enumerate(combos)}
    ids[harness.write("Scope 3.", {"user_id": "alpha"})] = {"user_id": "alpha"}
    c = harness.connector()
    scopes = c.discover()
    assert sorted((sorted(s.native.items()), s.est_count) for s in scopes) == [
        ([("agent_id", "planner")], 1),
        ([("agent_id", "planner"), ("user_id", "alpha")], 1),
        ([("user_id", "alpha")], 2),
    ]
    seen = [o for s in scopes for o in c.snapshot(s)]
    assert sorted(str(o.native_value) for o in seen) == sorted(ids)  # each memory exactly once
    for o in seen:
        want = {k: {"v": v, "h": HASHER.native(v)} for k, v in ids[str(o.native_value)].items()}
        assert o.event["scope"] == want


def test_get_and_get_many(harness):
    native_id = harness.write(f"Get me. {CANARY}", {"user_id": "alpha"})
    c = harness.connector()
    record = c.get(native_id)
    assert (
        record is not None
        and record.text == f"Get me. {CANARY}"
        and dict(record.scope) == {"user_id": "alpha"}
    )
    assert c.get("not-a-uuid") is None and c.get(str(uuid.uuid4())) is None
    upper = native_id.upper()
    many = c.get_many([upper, native_id, "x", str(uuid.uuid4())])
    assert set(many) == {upper, native_id} and many[upper].native_id == native_id


def test_init_does_no_io_and_session_is_read_only(harness):
    cls = memvoy_connectors.load("mem0_pgvector")
    unreachable = cls({"host": "db.invalid"}, {"conninfo": "host=db.invalid connect_timeout=1"}, HASHER)
    assert unreachable.builder.store["kind"] == "mem0"
    with pytest.raises(psycopg.OperationalError):
        unreachable.start_cursor()
    with pytest.raises(ValueError, match="^ro_credentials need a conninfo$"):
        cls({}, {}, HASHER).discover()
    with pytest.raises(ValueError, match="^store_ref is not a valid store ref override$"):
        cls({"store_ref": "nope"}, {}, HASHER)
    computed = harness.connector().builder.store["ref"]
    forced = f"pgvector:{HASHER.host_exact('db.compose:5432/postgres')}:{HASHER.native(harness.table)}"
    assert forced != computed and harness.connector(store_ref=forced).builder.store["ref"] == forced
    c = harness.connector()
    assert c._query("SHOW transaction_read_only") == [("on",)]
    superuser = cls(harness.address, {"conninfo": DSN}, HASHER)  # its role has no read-only default
    try:
        assert superuser._query("SHOW transaction_read_only") == [("on",)]
    finally:
        superuser.close()
    assert c.manifest()["backend"] == "pgvector" and c.capabilities().change_detection == "poll_updated_at"


def test_the_manifest_says_whether_the_credential_could_write(harness):
    import os

    def first_manifest(c: pgc.Mem0PgvectorConnector) -> dict[str, Any]:
        manifest = next(iter(c.observe_store())).event["manifest"]  # what the host sends at startup
        check(manifest, "connector-manifest")
        return manifest["capabilities"]  # type: ignore[no-any-return]

    c = harness.connector(history_db_path=None)
    assert "credential_can_write" not in c.manifest()["capabilities"]  # type: ignore[operator]  # no I/O
    assert first_manifest(c)["credential_can_write"] is False  # the SELECT-only role
    assert not [o for o in c.changes(None).observations if "manifest" in o.event]  # unchanged: not re-sent
    entity_table(harness)
    harness.admin(f"GRANT UPDATE (payload) ON {harness.table}_entities TO {RO_USER}")  # one column counts
    c.close()  # a reconnect sees the new grant, and the next poll re-sends the manifest
    (sent,) = [o for o in c.changes(None).observations if "manifest" in o.event]
    assert sent.event["manifest"]["capabilities"]["credential_can_write"] is True  # type: ignore[index]
    assert not [o for o in c.changes(None).observations if "manifest" in o.event]  # only once
    harness.admin(f"REVOKE UPDATE (payload) ON {harness.table}_entities FROM {RO_USER}")
    superuser = memvoy_connectors.load("mem0_pgvector")(harness.address, {"conninfo": DSN}, HASHER)
    try:
        assert first_manifest(superuser)["credential_can_write"] is True
    finally:
        superuser.close()
    missing = harness.connector(collection_name="no_such_collection", history_db_path=None)
    assert "credential_can_write" not in first_manifest(missing)  # unknown, never "cannot write"
    unreachable = memvoy_connectors.load("mem0_pgvector")(
        {"host": "db.invalid"}, {"conninfo": "host=db.invalid connect_timeout=1"}, HASHER
    )
    with pytest.raises(psycopg.OperationalError):
        list(unreachable.observe_store())  # discover() reports the failed connect, as before
    assert "credential_can_write" not in unreachable.manifest()["capabilities"]  # type: ignore[operator]
    os.chmod(harness.history, 0o444)  # the data plane's read-only mount
    assert first_manifest(harness.connector())["credential_can_write"] is False
    os.chmod(harness.history, 0o644)  # a writable history file could be written too
    assert first_manifest(harness.connector())["credential_can_write"] is True


def stamp(harness: PgHarness, native_id: str, ts: str) -> None:
    harness.admin(
        "UPDATE {table} SET payload = jsonb_set(payload, '{updated_at}', to_jsonb(%s::text)) WHERE id = %s",
        [ts, native_id],
    )


def db_today() -> str:
    with psycopg.connect(DSN) as conn:
        row = conn.execute("SELECT to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD')").fetchone()
    assert row is not None
    return str(row[0])


def test_cursor_orders_timestamps_bytewise(harness):
    """The cursor order must not depend on the database's collation (en_US and "C" disagree on a
    lower-case "t"). Compared byte-wise, a stamp of today with a lower-case "t" sorts above the bound
    (now minus the lag), so it is not polled while its day lasts; snapshot and reconcile see it."""
    today = db_today()
    first = harness.write("Collation one.", {"user_id": "alpha"})
    second = harness.write("Collation two.", {"user_id": "alpha"})
    stamp(harness, first, "2026-01-01T10:00:01+00:00")
    stamp(harness, second, f"{today}t00:00:00+00:00")
    c = harness.connector()
    assert c.start_cursor() == f"u:2026-01-01T10:00:01+00:00|{first}"
    assert [o.native_value for o in c.changes(None).observations] == [first]
    assert [o.native_value for o in c.snapshot_all()] == sorted([first, second])  # snapshot still lists it


def test_a_past_lower_case_t_stamp_is_polled_after_its_days_other_rows(harness):
    """A lower-case "t" stamp of an earlier day is below the bound, so it is polled; byte order puts it
    after every upper-case "T" row of that day. Those rows were already below the bound, so a cursor
    that passes them loses nothing they had not already given."""
    upper = harness.write("Upper-case T.", {"user_id": "alpha"})
    lower = harness.write("Lower-case t.", {"user_id": "alpha"})
    stamp(harness, upper, "2026-01-01T23:00:00+00:00")
    stamp(harness, lower, "2026-01-01t01:00:00+00:00")
    c = harness.connector()
    assert c.start_cursor() == f"u:2026-01-01t01:00:00+00:00|{lower}"
    seen, _ = drain(c, None)
    assert [o.native_value for o in seen] == [upper, lower]


@pytest.mark.parametrize("bad", ["now", "2099-01-01T00:00:00+00:00", "not a time"])
def test_a_future_or_malformed_stamp_does_not_freeze_the_cursor(harness, bad):
    """Mem0 keeps a caller's metadata created_at as updated_at verbatim; such a row must not move the
    cursor past every later write."""
    odd = harness.memory.add("Odd stamp.", infer=False, user_id="alpha", metadata={"created_at": bad})
    odd_id = str(odd["results"][0]["id"])
    with psycopg.connect(DSN) as conn:
        assert conn.execute(f"SELECT payload->>'updated_at' FROM {harness.table}").fetchone() == (bad,)
    c = harness.connector()
    cursor = c.start_cursor()
    assert cursor == "u:|"
    later = harness.write("Written after the odd row.", {"user_id": "alpha"})
    seen, cursor = drain(c, cursor)
    assert [o.native_value for o in seen] == [later]
    harness.update(odd_id, "Odd row, updated by Mem0 with a real stamp.")
    assert [o.native_value for o in drain(c, cursor)[0]] == [odd_id]


AGO = (
    "UPDATE {table} SET payload = jsonb_set(payload, '{{updated_at}}', to_jsonb(to_char("
    "(now() AT TIME ZONE 'utc') - interval '{ago} seconds', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"+00:00\"'))) "
    "WHERE id = %s"
)


def test_a_row_committed_late_within_the_lag_is_still_polled(harness):
    """T1 stamps t1 and commits after T2 (t2 > t1) has committed and been polled: the lag keeps t2 out
    of that poll, so the cursor never passes t1 before T1 is visible."""
    late = harness.write("Stamped first, committed second.", {"user_id": "alpha"})
    early = harness.write("Stamped second, committed first.", {"user_id": "alpha"})
    for native_id in (late, early):
        stamp(harness, native_id, "2000-01-01T00:00:00+00:00")
    c = harness.connector(poll_lag_s=5)
    cursor = c.start_cursor()
    with psycopg.connect(DSN) as t1:
        t1.execute(AGO.format(table=harness.table, ago=2), [late])  # T1: stamped t1, still open
        harness.admin(AGO.format(table="{table}", ago=1), [early])  # T2: t2 > t1, committed
        seen, cursor = drain(c, cursor)
        assert seen == []  # t2 is inside the lag window, so the cursor stays before t1
        t1.commit()
    seen, _ = drain(harness.connector(poll_lag_s=0), cursor)  # a poll after the lag has passed
    assert [o.native_value for o in seen] == [late, early]


def test_poll_lag_is_checked(harness):
    for bad in (-1, 3601, "10", True):
        with pytest.raises(ValueError, match="^poll_lag_s must be an integer from 0 to 3600$"):
            harness.connector(poll_lag_s=bad).start_cursor()


def test_discover_charges_the_throttle_per_scope_not_per_row(harness):
    for i in range(6):
        harness.write(f"Throttle {i}.", {"user_id": "alpha" if i < 4 else "beta"})
    rows: list[int] = []
    scopes = harness.connector(throttle=rows.append).discover()
    assert sorted(s.est_count or 0 for s in scopes) == [2, 4] and rows == [2]  # K scopes, not N rows


# --- reconcile and history (E, #59; design 10.5) ---------------------------------------------------


def known_of(observations: list[Observation]) -> dict[str, str]:
    return {str(o.id_hash): str(o.native_value) for o in observations if o.kind == "version.observed"}


def reconciled(
    c: Connector, known: Mapping[str, str], cursor: str | None = None, store: str = "mem0"
) -> dict[str, list[Observation]]:
    """reconcile()'s events for one store (default the collection; gaps carry no store), by kind."""
    out: dict[str, list[Observation]] = {}
    for o in c.reconcile(known, cursor):
        if o is PAUSE:  # a pause point between pages
            continue
        check(o.event, o.kind)
        kind = o.event.get("store", {}).get("kind", "mem0")  # type: ignore[attr-defined]
        if kind == store:
            out.setdefault(o.kind, []).append(o)
    return out


def test_reconcile_sends_absent_missed_rows_and_a_poll_window_gap(harness):
    kept = harness.write("Reconcile: kept.", {"user_id": "alpha"})
    gone = harness.write("Reconcile: deleted.", {"user_id": "alpha"})
    hidden = harness.write("Reconcile: future stamp, invisible to polling.", {"user_id": "beta"})
    c = harness.connector()
    known = known_of(snapshot(c))
    stamp(harness, hidden, "2099-01-01T00:00:00+00:00")
    harness.delete(gone)
    missed = harness.write("Reconcile: never polled, stamped long ago.", {"user_id": "beta"})
    stamp(harness, missed, "2020-01-01T00:00:00+00:00")
    recent = harness.write("Reconcile: written just now, not polled yet.", {"user_id": "beta"})
    rows: list[int] = []
    c = harness.connector(throttle=rows.append)
    got = reconciled(c, known)
    assert [o.native_value for o in got["record.absent"]] == [gone]
    assert got["record.absent"][0].event["observation"] == "reconcile"
    versions = {o.native_value: o for o in got["version.observed"]}
    assert set(versions) == {hidden, missed, recent}  # kept is known and pollable: not resent
    assert all(
        o.event["observation"] == "reconcile" and o.event["precision"] == "coarse" for o in versions.values()
    )
    assert versions[missed].event["content_hash"] == HASHER.content(
        "Reconcile: never polled, stamped long ago."
    )
    (gap,) = got["gap"]
    assert gap.event["reason"] == "poll_window" and gap.event["count_exact"] == 1  # missed only
    (done,) = got["reconcile.done"]
    assert (done.event["seen"], done.event["absent"], done.event["status"]) == (4, 1, "ok")
    assert sum(rows) >= 4 and kept not in versions


def test_reconcile_counts_an_unknown_row_the_poll_cannot_see_as_missed(harness):
    odd = harness.write("Reconcile: future stamp, never known.", {"user_id": "alpha"})
    stamp(harness, odd, "2099-01-01T00:00:00+00:00")
    got = reconciled(harness.connector(), {})
    assert [o.native_value for o in got["version.observed"]] == [odd]
    assert got["gap"][0].event["count_exact"] == 1 and "record.absent" not in got


def test_reconcile_does_not_count_rows_inside_the_lag_or_skew_as_missed(harness):
    """A pass that runs while agents write: their newest rows, stamped within poll_lag_s (or a little
    ahead, a writer's clock skew), are read by a later poll, so they are resent but never counted.
    Rows the poll can never read (far future, not ISO, null) still are (task d6ace923)."""
    in_lag = harness.write("Reconcile: written 5 s ago, inside the lag.", {"user_id": "alpha"})
    skewed = harness.write("Reconcile: stamped 60 s ahead by a fast clock.", {"user_id": "alpha"})
    future = harness.write("Reconcile: stamped far in the future.", {"user_id": "alpha"})
    not_iso = harness.write("Reconcile: stamp is not ISO.", {"user_id": "alpha"})
    no_stamp = harness.write("Reconcile: no stamp at all.", {"user_id": "alpha"})
    harness.admin(AGO.format(table="{table}", ago=5), [in_lag])
    harness.admin(AGO.format(table="{table}", ago=-60), [skewed])
    stamp(harness, future, "2099-01-01T00:00:00+00:00")
    stamp(harness, not_iso, "yesterday")
    harness.admin("UPDATE {table} SET payload = payload - 'updated_at' WHERE id = %s", [no_stamp])
    every = {in_lag, skewed, future, not_iso, no_stamp}
    c = harness.connector(poll_lag_s=30)
    for cursor in (None, c.start_cursor()):
        got = reconciled(c, {}, cursor)
        assert {o.native_value for o in got["version.observed"]} == every
        (gap,) = got["gap"]
        assert gap.event["count_exact"] == 3  # future, not_iso, no_stamp; not in_lag or skewed
    harness.admin("DELETE FROM {table} WHERE id <> ALL(%s::uuid[])", [[in_lag, skewed]])
    assert "gap" not in reconciled(c, {}, c.start_cursor())


def test_reconcile_resends_a_known_unpollable_row_at_most_daily(harness, monkeypatch):
    """With reconcile every few minutes, a known row the poll cannot see is resent once a day, not on
    every pass, unless its stamp changed (task e1ff31ae); an unknown one is sent every time, and a
    restart resends once."""
    odd = harness.write("Reconcile: future stamp, known.", {"user_id": "alpha"})
    plain = harness.write("Reconcile: pollable, known.", {"user_id": "alpha"})
    stamp(harness, odd, "2099-01-01T00:00:00+00:00")
    clock = [1000.0]
    monkeypatch.setattr(pgc.time, "monotonic", lambda: clock[0])
    c = harness.connector()
    known = known_of(snapshot(c))
    fresh = harness.write("Reconcile: future stamp, never known.", {"user_id": "beta"})
    stamp(harness, fresh, "2099-01-01T00:00:00+00:00")

    def sent() -> set[object]:
        return {o.native_value for o in reconciled(c, known).get("version.observed", [])}

    assert sent() == {odd, fresh}
    clock[0] += pgc.UNPOLLABLE_RESEND_S - 1
    assert sent() == {fresh}  # odd was sent less than a day ago; fresh is still unknown
    clock[0] += 1
    assert sent() == {odd, fresh}  # a day later
    assert sent() == {fresh}
    clock[0] += 60
    stamp(harness, odd, "2099-01-01T00:00:01+00:00")  # updated by a writer whose clock is fast
    assert sent() == {odd, fresh}  # a new stamp is resent within the day
    assert sent() == {fresh}
    assert {o.native_value for o in reconciled(harness.connector(), known)["version.observed"]} == {
        odd,
        fresh,
    }  # a new instance (a restart) resends once
    stamp(harness, odd, "2026-01-01T00:00:00+00:00")
    assert sent() == {fresh} and plain  # now pollable: not resent, and forgotten
    assert c._unpollable_sent is not None and HASHER.native(odd) not in c._unpollable_sent


def test_reconcile_ignores_known_entries_of_another_key(harness):
    """A key change (or a corrupt state entry) must never turn into false deletes."""
    native_id = harness.write("Reconcile: other key.", {"user_id": "alpha"})
    c = harness.connector()
    known = known_of(snapshot(c))
    harness.delete(native_id)
    foreign = {"k1:" + "A" * 43: native_id, "k1:" + "B" * 43: str(uuid.uuid4())}
    got = reconciled(c, {**foreign, **known})
    assert [o.native_value for o in got["record.absent"]] == [native_id]  # once, from the valid entry
    assert reconciled(c, foreign).get("record.absent") is None


def test_reconcile_resends_a_row_known_under_another_key_without_a_gap(harness):
    """After a key change every row is unknown under the new key: resent (re-keyed), never missed."""
    old_row = harness.write("Reconcile: observed under the old key.", {"user_id": "alpha"})
    stamp(harness, old_row, "2020-01-01T00:00:00+00:00")
    got = reconciled(harness.connector(), {"k1:" + "A" * 43: old_row})
    assert [o.native_value for o in got["version.observed"]] == [old_row]
    assert "gap" not in got and "record.absent" not in got


def test_reconcile_with_the_cursor_counts_only_rows_the_poll_passed(harness):
    """A backlog (the poll far behind) is not loss: with the cursor only rows at or before it count."""
    passed = harness.write("Reconcile: before the cursor, never polled.", {"user_id": "alpha"})
    stamp(harness, passed, "2019-01-01T00:00:00+00:00")
    backlog = harness.write("Reconcile: after the cursor, hours old.", {"user_id": "alpha"})
    stamp(harness, backlog, "2020-01-01T00:00:00+00:00")
    tie = harness.write("Reconcile: the cursor's stamp, a later id.", {"user_id": "alpha"})
    stamp(harness, tie, "2019-06-01T00:00:00.000000+00:00")
    cursor = f"u:2019-06-01T00:00:00.000000+00:00|{pgc.NIL_ID}"
    c = harness.connector()
    got = reconciled(c, {}, cursor)
    assert {o.native_value for o in got["version.observed"]} == {passed, backlog, tie}
    assert got["gap"][0].event["count_exact"] == 1  # passed only: (stamp, id) order, as the poll reads
    assert reconciled(c, {})["gap"][0].event["count_exact"] == 3  # no cursor: the RECENT_S rule
    assert "gap" not in reconciled(c, {}, "u:|")  # the empty-store cursor passed nothing
    with pytest.raises(ValueError, match="cursor"):
        reconciled(c, {}, "git:abc")


def test_reconcile_pauses_after_each_page_and_the_poll_can_run_between(harness, monkeypatch):
    """None after every page, also a page with nothing to send, so no next() reads two pages (the host
    times each call); changes() on the same instance between pages leaves the pass intact."""
    monkeypatch.setattr(pgc, "PAGE", 2)
    for i in range(5):
        harness.write(f"Reconcile pause {i}.", {"user_id": "alpha"})
    c = harness.connector()
    known = known_of(snapshot(c))
    cursor = c.start_cursor()
    it = c.reconcile(known, cursor)
    kinds = []
    for o in it:
        kinds.append("PAUSE" if o is PAUSE else o.kind)
        if o is PAUSE:
            c.changes(cursor)  # a poll between pages
    assert kinds[:4] == ["PAUSE", "PAUSE", "PAUSE", "reconcile.done"]  # pages of 2, 2, 1; all known
    # Then the side passes (history rows of the 5 writes: pages of 2, 2, 1), each page closed by a PAUSE.
    history = kinds[4 : kinds.index("reconcile.done", 4) + 1]
    assert history.count("PAUSE") == 3 and history.count("version.observed") == 5


def test_reconcile_pages_and_reports_an_error(harness, monkeypatch):
    monkeypatch.setattr(pgc, "PAGE", 2)
    ids = [harness.write(f"Reconcile page {i}.", {"user_id": "alpha"}) for i in range(5)]
    c = harness.connector()
    known = known_of(snapshot(c))
    got = reconciled(c, known)
    assert got["reconcile.done"][0].event["seen"] == 5 and ids
    assert "version.observed" not in got and "gap" not in got  # nothing missed: no empty gap

    calls = {"n": 0}
    real = c._query

    def failing(query: str, params: Any = ()) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("database went away")
        return real(query, params)

    monkeypatch.setattr(c, "_query", failing)
    done: list[Observation] = []
    with pytest.raises(RuntimeError):
        for o in c.reconcile(known):
            if o is not PAUSE:
                done.append(o)
    (error,) = [o for o in done if o.kind == "reconcile.done"]
    check(error.event, "reconcile.done")
    assert error.event["status"] == "error" and error.event["error_class"] == "RuntimeError"


def history_ids(path: str, native_id: str) -> list[tuple[str, str]]:
    import sqlite3

    with sqlite3.connect(path) as conn:
        return conn.execute(
            "SELECT id, event FROM history WHERE memory_id = ? ORDER BY created_at, rowid", (native_id,)
        ).fetchall()


def test_get_version_reads_the_history_file_read_only(harness):
    native_id = harness.write(f"History v1. {CANARY}", {"user_id": "alpha"})
    harness.update(native_id, "History v2.")
    rows = history_ids(harness.history, native_id)
    assert [e for _, e in rows] == ["ADD", "UPDATE"]
    before = os.stat(harness.history).st_mtime_ns
    c = harness.connector()
    assert c.capabilities().history == "full" and c.manifest()["capabilities"]["history"] == "full"  # type: ignore[index]
    first = c.get_version(native_id, rows[0][0])
    second = c.get_version(native_id, rows[1][0])
    assert first is not None and first.text == f"History v1. {CANARY}" and CANARY not in repr(first)
    assert second is not None and second.text == "History v2." and second.native_version_ref == rows[1][0]
    assert c.get_version(str(uuid.uuid4()), rows[0][0]) is None  # the row belongs to another memory
    assert c.get_version(native_id, "no-such-row") is None
    assert os.stat(harness.history).st_mtime_ns == before
    harness.delete(native_id)
    delete_row = history_ids(harness.history, native_id)[-1][0]
    assert c.get_version(native_id, delete_row) is None  # a delete row holds no version


def test_history_mode_follows_the_file(harness, tmp_path):
    missing = harness.connector(history_db_path=str(tmp_path / "absent.db"))
    assert missing.capabilities().history == "partial"
    assert missing.get_version(str(uuid.uuid4()), "x") is None
    none = harness.connector(history_db_path=None)
    assert none.capabilities().history == "none" and none.get_version("x", "y") is None
    harness.write("History mode.", {"user_id": "alpha"})
    assert {o.event["history"] for o in snapshot(missing)} == {"partial"}
    with pytest.raises(ValueError, match="absolute"):
        harness.connector(history_db_path="relative.db").capabilities()


# ---- side copies: the entity table (Mem0 gaps G2, memvoy#108) ------------------------------------------


def entity_table(harness: PgHarness, grant: bool = True) -> str:
    """Mem0 2.2.1's entity table for the collection, made the way Mem0 makes it (its pgvector store
    with the `_entities` collection name)."""
    name = mem0.memory.main._entity_collection_name("pgvector", harness.table)
    harness.memory.entity_store.create_col()
    if grant:
        harness.admin(f"GRANT SELECT ON {name} TO {RO_USER}")
    return name


def add_entity(harness: PgHarness, text: str, linked: list[str], scope: Mapping[str, str]) -> str:
    entity_id = str(uuid.uuid4())
    payload = {"data": text, "entity_type": "PERSON", "linked_memory_ids": linked, **scope}
    harness.memory.entity_store.insert(
        vectors=[FakeEmbedder().embed(text)], ids=[entity_id], payloads=[payload]
    )
    return entity_id


def test_entities_are_side_store_versions_with_derived_from(harness):
    first = harness.write(f"Entities: {CANARY}", {"user_id": "alpha"})
    second = harness.write("Entities: another memory.", {"user_id": "alpha"})
    entity_table(harness)
    ent = add_entity(harness, f"Ada {CANARY}", [first, second.upper(), "not-a-uuid"], {"user_id": "alpha"})
    c = harness.connector()
    known = known_of(snapshot(c))
    got = reconciled(c, known, store="mem0_entities")
    (obs,) = got["version.observed"]
    main_ref = c.builder.store["ref"]
    assert obs.event["store"] == {
        "kind": "mem0_entities",
        "ref": "mem0_entities" + main_ref[len("pgvector") :],
        "side_of": main_ref,
    }
    assert obs.native_value == f"entity:{ent}" and obs.event["content_hash"] == HASHER.content(
        f"Ada {CANARY}"
    )
    assert [d["v"] for d in obs.event["derived_from"]] == [first, second]  # type: ignore[index, union-attr]
    assert obs.event["scope"] == {"user_id": {"v": "alpha", "h": HASHER.native("alpha")}}
    assert CANARY not in orjson.dumps(obs.event).decode()
    (done,) = got["reconcile.done"]
    assert (done.event["seen"], done.event["absent"], done.event["status"]) == (1, 0, "ok")
    assert "record.absent" not in reconciled(c, known)  # the collection's own pass is unchanged

    known.update(known_of(got["version.observed"]))
    assert "version.observed" not in reconciled(c, known, store="mem0_entities")  # unchanged: not resent
    third = harness.write("Entities: a third memory.", {"user_id": "alpha"})
    harness.admin(
        "UPDATE {table}_entities SET payload = jsonb_set(payload, '{linked_memory_ids}', "
        "payload->'linked_memory_ids' || to_jsonb(%s::text))",
        [third],
    )
    (changed,) = reconciled(c, known, store="mem0_entities")["version.observed"]
    assert [d["v"] for d in changed.event["derived_from"]] == [first, second, third]  # type: ignore[index, union-attr]

    harness.admin("DELETE FROM {table}_entities")
    gone = reconciled(c, known, store="mem0_entities")
    assert [o.native_value for o in gone["record.absent"]] == [f"entity:{ent}"]
    assert gone["record.absent"][0].event["store"]["kind"] == "mem0_entities"  # type: ignore[index]
    assert "record.absent" not in reconciled(c, known)  # an entity id is never absent from the collection


def test_an_entity_table_without_grant_or_pinned_columns_is_reported(harness):
    entity_table(harness, grant=False)
    c = harness.connector()
    (done,) = reconciled(c, {}, store="mem0_entities")["reconcile.done"]
    assert (done.event["status"], done.event["error_class"]) == ("error", "SideStoreMissing")

    harness.admin("DROP TABLE {table}_entities")
    harness.admin("CREATE TABLE {table}_entities (id uuid PRIMARY KEY, body text)")
    harness.admin(f"GRANT SELECT ON {harness.table}_entities TO {RO_USER}")
    got = reconciled(c, {}, store="mem0_entities")
    assert got["reconcile.done"][0].event["error_class"] == "SideSchemaUnknown"
    assert "version.observed" not in got
    assert reconciled(c, {})["reconcile.done"][0].event["status"] == "ok"  # the collection's pass goes on


def test_no_entity_table_is_silent_until_entities_were_seen(harness):
    harness.write("No entities yet.", {"user_id": "alpha"})
    c = harness.connector()
    assert reconciled(c, {}, store="mem0_entities") == {}
    ent = "entity:" + str(uuid.uuid4())
    (done,) = reconciled(c, {HASHER.native(ent): ent}, store="mem0_entities")["reconcile.done"]
    assert done.event["error_class"] == "SideStoreMissing" and done.event["absent"] == 0


# ---- probing the side copies read-only (plan and prove S2; Mem0 gaps G3) ------------------------------


def entity_links(harness: PgHarness) -> dict[str, object]:
    """Entity text -> linked_memory_ids of every entity row."""
    with psycopg.connect(DSN) as conn:
        rows = conn.execute(f"SELECT payload FROM {harness.table}_entities").fetchall()
    return {p["data"]: p.get("linked_memory_ids") for (p,) in rows}


def customer_runs(harness: PgHarness, ids: list[str], scopes: list[dict[str, str]]) -> None:
    """The export's entity statements, run as the customer would (here with the admin role): Memvoy never
    runs them."""
    from psycopg import sql
    from psycopg.types.json import Jsonb

    from memvoy_export.mem0_pgvector import ENTITY_DELETE, ENTITY_UNLINK

    params = {"ids": [i.lower() for i in ids], "scopes": [Jsonb(s) for s in scopes]}
    table = sql.Identifier(f"{harness.table}_entities")
    with psycopg.connect(DSN) as conn:
        for statement in (ENTITY_DELETE, ENTITY_UNLINK):
            conn.execute(sql.SQL(statement).format(table=table), params)


def test_the_read_only_role_cannot_write(harness):
    with psycopg.connect(DSN) as conn:
        (can,) = conn.execute(
            "SELECT has_table_privilege(%s, %s, 'INSERT, UPDATE, DELETE, TRUNCATE')", [RO_USER, harness.table]
        ).fetchone()  # type: ignore[misc]
    assert can is False  # the connector contract tests and the probes all run as this role
    with pytest.raises((psycopg.errors.ReadOnlySqlTransaction, psycopg.errors.InsufficientPrivilege)):
        harness.write_with_read_credentials()


def test_the_entity_probe_counts_what_mem0s_delete_leaves_and_the_export_removes(harness):
    m1, m2 = str(uuid.uuid4()), str(uuid.uuid4())  # linked ids only: the collection rows do not matter
    entity_table(harness)
    alpha = {"user_id": "alpha"}

    def seed() -> None:
        harness.admin("DELETE FROM {table}_entities")
        for text, linked in (("Ada", [m1]), ("Bob", [m1, m2]), ("Cy", [m2]), ("Di", [])):
            add_entity(harness, f"{text} {CANARY}", linked, alpha)

    seed()
    harness.memory._remove_memory_from_entity_store(m1, alpha)  # what Mem0 2.2.1 does on delete
    expected = entity_links(harness)
    assert sorted(expected) == [f"{t} {CANARY}" for t in ("Bob", "Cy", "Di")]
    seed()
    c = harness.connector()  # the read-only role
    got = c.probe([m1.upper()], [])
    assert got["entities"].status == "remaining" and got["entities"].rows == 2  # Ada, Bob
    assert got["history"].status == "clean"  # linked ids only: Mem0 wrote no history for them
    assert got["messages"].status == "not_checkable"  # no subject scope
    assert CANARY not in repr(got)
    customer_runs(harness, [m1], [])
    assert entity_links(harness) == expected  # the export applies Mem0's own rule
    assert c.probe([m1], [])["entities"].status == "clean"
    add_entity(harness, "Eve", [m2.upper(), m1], alpha)  # case does not hide a link
    assert c.probe([m2], [])["entities"].rows == 3
    customer_runs(harness, [m2], [])
    assert entity_links(harness) == {f"Di {CANARY}": [], "Eve": [m1]}


ALPHA = [{"user_id": "alpha"}]


def test_the_entity_probe_selects_a_subjects_entities(harness):
    c = harness.connector()
    assert c.probe([], ALPHA)["entities"].status == "absent"  # Mem0 made no entity table yet
    entity_table(harness)
    mine = add_entity(harness, "Mine", [], {"user_id": "alpha", "agent_id": "bot"})
    add_entity(harness, "Theirs", [str(uuid.uuid4())], {"user_id": "beta"})
    assert c.probe([], [{"user_id": "alpha", "agent_id": "other"}])["entities"].status == "clean"
    assert c.probe([], [{"user_id": "alpha", "agent_id": "bot"}])["entities"].rows == 1
    assert c.probe([], ALPHA)["entities"].rows == 1
    customer_runs(harness, [], ALPHA)
    assert list(entity_links(harness)) == ["Theirs"] and mine
    assert c.probe([], ALPHA)["entities"].status == "clean"
    missing = harness.connector(collection_name="no_such_collection").probe([], ALPHA)
    assert missing["entities"].error_class == "SideStoreMissing"  # never "absent" (verified)
    harness.admin("DROP TABLE {table}_entities")


def test_entity_values_list_what_the_probe_selects(harness):
    """PP4b: the distinct scope values of the entity rows, read-only; a value listed resolves a hashed
    subject, and the probe with it counts the same rows as with the typed subject."""
    c = harness.connector()
    assert c.subject_values(["entities"])["entities"].status == "absent"  # no entity table yet
    entity_table(harness)
    add_entity(harness, f"Mine {CANARY}", [], {"user_id": "alpha", "agent_id": "bot"})
    add_entity(harness, "Theirs", [], {"user_id": "beta", "run_id": "r9"})
    got = c.subject_values(["entities"])["entities"]
    assert got.status == "ok" and got.rows == 2
    assert got.values == {
        "user_id": frozenset({"alpha", "beta"}),
        "agent_id": frozenset({"bot"}),
        "run_id": frozenset({"r9"}),
    }
    assert "alpha" not in repr(got) and CANARY not in repr(got)  # values never in a repr
    resolved = [{"user_id": "alpha", "agent_id": "bot"}]
    assert c.probe([], resolved, ["entities"]) == {"entities": c.probe([], resolved)["entities"]}
    # Only JSON strings are listed: a number is never selected by payload @> {"user_id": "7"}.
    add_entity(harness, "Numbered", [], {"user_id": 7})  # type: ignore[dict-item]
    assert c.subject_values(["entities"])["entities"].values["user_id"] == {"alpha", "beta"}
    assert c.subject_values(["entities"], max_rows=1)["entities"].status == "scan_incomplete"
    assert c.subject_values(["entities"], max_values=3)["entities"].status == "scan_incomplete"  # 4 values
    missing = harness.connector(collection_name="no_such_collection").subject_values(["entities"])
    assert missing["entities"].error_class == "SideStoreMissing"  # never "absent"
    harness.admin("DROP TABLE {table}_entities")


# ---- the customer's rollback script against a real Mem0 (plan and prove S3) --------------------------


def test_the_export_script_rolls_back_a_real_mem0(harness, capsys):
    import hashlib

    from memvoy_export import mem0_pgvector as export

    def md5(text: str) -> str:
        return hashlib.md5(text.encode()).hexdigest()  # noqa: S324 - Mem0's own hash

    scope = {"user_id": "alpha"}
    old, new = f"{CANARY} likes tea", f"{CANARY} likes coffee"
    updated = harness.write(old, scope)
    harness.update(updated, new)
    deleted = harness.write(f"{CANARY} was deleted", scope)
    harness.delete(deleted)
    wrong = harness.write(f"{CANARY} a wrong fact", scope)
    changed = harness.write(f"{CANARY} as planned", scope)
    c = harness.connector()

    def add_ref(native_id: str) -> str:
        with sqlite3.connect(harness.history) as conn:
            (ref,) = conn.execute(
                "SELECT id FROM history WHERE memory_id = ? AND event = 'ADD'", (native_id,)
            ).fetchone()
        return str(ref)

    # What the data plane does: read the old text and the current record, check them, then generate.
    items = [
        {
            "n": 1,
            "op": "update",
            "native_id": updated,
            "text": c.get_version(updated, add_ref(updated)).text,  # type: ignore[union-attr]
            "md5": md5(c.get(updated).text),  # type: ignore[union-attr]
        },
        {
            "n": 2,
            "op": "recreate",
            "native_id": deleted,
            "text": c.get_version(deleted, add_ref(deleted)).text,  # type: ignore[union-attr]
            "scope": scope,
        },
        {"n": 3, "op": "delete", "native_id": wrong, "md5": md5(c.get(wrong).text)},  # type: ignore[union-attr]
        {"n": 4, "op": "delete", "native_id": changed, "md5": md5(f"{CANARY} as planned")},
    ]
    harness.update(changed, f"{CANARY} newer than the plan")  # the agent writes after the export
    namespace: dict[str, Any] = {"__name__": "memvoy_plan"}
    exec(compile(export.script("python", "01JF3Q8M2N4P6R8T0V2X4Z6B8F", items), "plan.py", "exec"), namespace)  # noqa: S102
    store = namespace["OssStore"](harness.memory)  # the customer's own Memory
    assert namespace["main"](["--apply"], store=store) == 1  # item 4 skipped
    out = capsys.readouterr().out
    assert "item 4 delete: skipped: the memory changed since the plan" in out and CANARY not in out

    # Prove it read-only, as verify will.
    assert c.get(updated).text == old  # type: ignore[union-attr]
    assert c.get(wrong) is None and c.get(deleted) is None
    assert c.get(changed).text == f"{CANARY} newer than the plan"  # type: ignore[union-attr]
    recreated = [
        r
        for r in harness.memory.get_all(filters=scope, top_k=100)["results"]
        if r["memory"] == items[1]["text"]
    ]
    assert len(recreated) == 1 and recreated[0]["id"] != deleted
    assert f"recreated as {recreated[0]['id']}" in out
    assert namespace["main"](["--apply"], store=store) == 1  # a re-run adds nothing
    assert "item 2 recreate: already applied" in capsys.readouterr().out
    assert (
        len(
            [
                r
                for r in harness.memory.get_all(filters=scope, top_k=100)["results"]
                if r["memory"] == items[1]["text"]
            ]
        )
        == 1
    )


def test_the_erasure_script_purges_side_copies_of_a_real_mem0(harness, capsys):
    import hashlib

    from memvoy_export import mem0_pgvector as export

    alpha, beta = {"user_id": "alpha"}, {"user_id": "beta"}
    about = harness.write(f"{CANARY} alpha's secret", alpha)
    kept = harness.write("beta's own memory", beta)
    entity_table(harness)
    add_entity(harness, f"Ada {CANARY}", [about], alpha)  # alpha's: in her scope
    add_entity(harness, "Shared", [about, kept], beta)  # beta's, linking both: only the link goes
    add_entity(harness, "Lone", [about.upper()], beta)  # beta's, linking only hers: the row goes
    add_entity(harness, "Beta only", [kept], beta)
    harness.memory.db.save_messages(
        [{"role": "user", "content": f"{CANARY} hi"}], mem0.memory.main._build_session_scope(alpha)
    )
    harness.memory.db.save_messages(
        [{"role": "user", "content": "beta hi"}], mem0.memory.main._build_session_scope(beta)
    )
    md5 = hashlib.md5(f"{CANARY} alpha's secret".encode()).hexdigest()  # noqa: S324 - Mem0's own hash
    items = [
        {"n": 1, "op": "delete", "native_id": about, "md5": md5},
        {"n": 2, "op": "purge_side", "native_id": about, "side": "entities"},
        {"n": 3, "op": "purge_side", "native_id": about, "side": "history"},
        {"n": 4, "op": "purge_side", "side": "messages"},
    ]
    c = harness.connector()  # the read-only role, as verify
    assert {s: r.status for s, r in c.probe([about], [alpha]).items()} == dict.fromkeys(
        ("entities", "history", "messages"), "remaining"
    )
    namespace: dict[str, Any] = {"__name__": "memvoy_plan"}
    source = export.script("python", "01JF3Q8M2N4P6R8T0V2X4Z6B8F", items, subjects=[alpha])
    exec(compile(source, "plan.py", "exec"), namespace)  # noqa: S102 - the generated script
    store = namespace["OssStore"](harness.memory)  # the customer's own Memory

    assert namespace["main"]([], store=store) == 0  # a dry run changes nothing
    assert "item 2 purge_side entities: would purge 3 entities row(s)" in capsys.readouterr().out
    assert c.get(about) is not None and len(entity_links(harness)) == 4

    assert namespace["main"](["--apply"], store=store) == 0
    out = capsys.readouterr().out
    assert "item 1 delete: deleted" in out and "item 4 purge_side messages: purged 1 messages row(s)" in out
    assert CANARY not in out
    got = c.probe([about], [alpha])
    assert {s: r.status for s, r in got.items()} == dict.fromkeys(
        ("entities", "history", "messages"), "clean"
    )
    assert entity_links(harness) == {"Shared": [kept], "Beta only": [kept]}  # beta keeps her own
    assert c.get(kept) is not None
    with sqlite3.connect(harness.history) as conn:
        assert conn.execute("SELECT count(*) FROM messages").fetchone() == (1,)  # beta's
        assert conn.execute("SELECT count(*) FROM history WHERE memory_id = ?", (kept,)).fetchone() == (1,)
    assert namespace["main"](["--apply"], store=store) == 0  # a re-run is harmless
    assert capsys.readouterr().out.count("already applied") == 4
