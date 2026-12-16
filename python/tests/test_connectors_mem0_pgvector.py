"""Mem0 pgvector connector (issue #57, design 10.3, 10.4) against Postgres 16 + pgvector.

Memories are written with plain Mem0 (a fake embedder, `infer=False`, so no LLM). Set
MEMVOY_TEST_PGVECTOR to a superuser DSN of a disposable pgvector database to run these tests, e.g.
`docker run -d -e POSTGRES_PASSWORD=admin -p 127.0.0.1:55440:5432 pgvector/pgvector:pg16` and
`postgresql://postgres:admin@127.0.0.1:55440/postgres`. CI runs them against a service container.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Iterator, Mapping
from typing import Any

import orjson
import pytest
from test_connectors_contract import check
from test_sdk_mem0 import HASHER, producer  # noqa: F401 - `producer` is a fixture

import memvoy_connectors
from memvoy_connectors import Connector, Observation, Throttle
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
            {**self.address, "poll_lag_s": 0, **config}, {"conninfo": self.ro_dsn}, self.hasher, throttle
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

    def deletes(
        self, connector: Connector, cursor: str | None, known: Mapping[str, str]
    ) -> list[Observation]:
        return []  # deletes are found by reconcile, which lands in E (#59)

    def admin(self, query: str, params: list[object] | None = None) -> None:
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(query.replace("{table}", self.table), params)  # type: ignore[arg-type]

    def close(self) -> None:
        for c in self._connectors:
            c.close()
        self.memory.vector_store.connection_pool.close()
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {self.table}")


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

    def test_delete_detection(self) -> None:
        pytest.skip("pgvector deletes are found by reconcile (E, #59)")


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
