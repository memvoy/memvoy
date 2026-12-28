"""Mem0 with pgvector: discover, snapshot, changes, reconcile and history (design 10.3-10.5).

Reads Mem0's collection table (`id UUID, vector, payload JSONB`) with a read-only Postgres role. Only
the payload fields it needs are selected: never the vector, and never Mem0's unkeyed md5 `hash` (PC-17)
or `text_lemmatized`. Memory text (`payload->>'data'`) is hashed by the builder and dropped.

Config (`config`) mirrors the agent's Mem0 `vector_store.config` without the password, so `store.ref`
equals the SDK's: `collection_name`, and `host`/`port`/`dbname`/`user` or `connection_string`; plus an
optional `store_ref` (MEMVOY_STORE_REF syntax) when the agent and the connector reach the database under
different names. `ro_credentials` holds `conninfo`, a libpq connection string for the read-only role.
Optional `history_db_path`: Mem0's history SQLite file (absolute path, mounted read-only), opened with
`mode=ro`. With it readable, `get_version` reads old versions and history is `full`; configured but
unreadable gives `partial`; not configured, `none`.

Changes compare Mem0's `updated_at` text byte-wise (COLLATE "C"), which orders the UTC ISO strings that
Mem0 2.x writes. A suggested index: `CREATE INDEX ON <table> (((payload->>'updated_at') COLLATE "C"), id)`.
Polls and the start cursor only read rows stamped at or before the database clock minus `poll_lag_s`
(config, default 10 s). So a row that commits up to that long after its timestamp (a slow transaction,
writer clock skew) is still read, and a row whose `updated_at` is in the future, not ISO, or not UTC
(Mem0 keeps a caller's `created_at` as is) cannot move the cursor past later writes. Rows outside that
window (skew or a commit delay above the lag, a backdated stamp), versions between two polls, and deletes
are left to snapshot and reconcile; versions are therefore `coarse`.

Reconcile (daily, `known` = id hash -> plain id from the host's state) is one keyset pass by id reading
ids and stamps; full rows are read only for the ones it sends. It sends:
- `version.observed(observation="reconcile")` for a row not in `known` (never observed), every time,
  and for a known row the poll cannot see (stamp above the bound: future, not ISO, lower-case "t", or
  null) when its stamp differs from the one last sent (a writer with a fast clock re-stamps it on each
  update, so only reconcile sees those changes) and otherwise at most every `UNPOLLABLE_RESEND_S` (a
  day). The last send time and stamp per id hash are kept in memory, so a restart resends each once;
- `record.absent` for a known id no longer in the table (only entries whose hash matches this
  connector's key, so a key change never turns into false deletes);
- `gap(poll_window, count_exact)` counting rows that were missed, not merely not polled yet: unknown rows
  the poll can never see (stamp more than `SKEW_S` after the database clock, not ISO, lower-case "t", or
  null), and unknown rows the poll has already passed. A row stamped within `poll_lag_s` (or up to
  `SKEW_S` ahead, a writer's clock skew) is read by a later poll once the bound passes its stamp, so a
  pass that runs while agents write counts none of their newest rows. With the host's committed poll
  `cursor` (from the same state as `known`), "passed" means at or before the cursor, so a backlog the next
  polls will read is not counted. Without it, it means stamped more than `RECENT_S` before the bound,
  which over-counts while the poll is more than `RECENT_S` behind: a host without the cursor should skip
  reconcile while `changes()` reports more pages. A row whose plain id is in `known` under another key
  (a key change) was observed: it is resent, which re-keys it, but never counted;
- `reconcile.done` with the rows seen and absences (status "error" and the class name if the pass fails).
A known row whose change committed later than `poll_lag_s` after its stamp is not detected: the state
keeps no content hashes. Text is read only for rows sent, hashed, and dropped. A pass holds one id hash
per row (about 100 B each) to find absences.

After the collection's pass, reconcile reads Mem0's side copies (see `mem0_side`) as their own stores
(`store.side_of` = this store's ref): the entity table `<collection>_entities` (the read-only role
needs SELECT on it too), with a `derived_from` edge per `linked_memory_ids`, and the history file's
`history` and `messages` tables. Side native ids are prefixed (`entity:`, `history:`, `message:`) and
`known` is split by prefix, so the collection's absence check never sees them. Polls and snapshots read
the collection only; a side row is first sent by the next reconcile. Entities have no timestamp: the
connector keeps one payload digest per entity id in memory and resends an entity whose payload changed
(after a restart, every entity once). Messages are churn (Mem0 keeps the last 10 per scope): their
observations carry no id hash and their pass sends no absences.
"""

from __future__ import annotations

import os
import sqlite3
import time
import uuid
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from memvoy import _storeref

from . import mem0_probe as probe_mod
from . import mem0_side as side_mod
from . import register
from .contract import (
    PAUSE,
    Capabilities,
    ChangeBatch,
    Connector,
    History,
    Observation,
    ObservationMode,
    Pause,
    Record,
    ScopeInfo,
    SideCopy,
)
from .emitter import Builder

if TYPE_CHECKING:
    import psycopg

PAGE = 1000
SCOPE_KEYS = ("user_id", "agent_id", "run_id")  # Mem0 entity ids, as the SDK sends them
NIL_ID = "00000000-0000-0000-0000-000000000000"
CURSOR_PREFIX = "u:"
CONNECT_TIMEOUT_S = 10
STATEMENT_TIMEOUT_MS = 25_000  # under the host's 30 s per-call timeout
POLL_LAG_S = 10
MAX_POLL_LAG_S = 3600
RECENT_S = 3600  # reconcile: an unknown row stamped within this before the bound may just not be polled yet
UNPOLLABLE_RESEND_S = 86_400  # reconcile: a known unpollable row with an unchanged stamp: resent this often
SKEW_S = 300  # reconcile: a stamp up to this far after the database clock is skew; a later poll reads it
HISTORY_TIMEOUT_S = 5

# Selected columns, in order: id, text, updated_at, author, then the scope keys.
_COLUMNS = "id, payload->>'data', payload->>'updated_at', payload->>'attributed_to', " + ", ".join(
    f"payload->>'{k}'" for k in SCOPE_KEYS
)
_UPDATED = "(payload->>'updated_at') COLLATE \"C\""
# The newest stamp a poll reads: the database clock minus the lag, in Mem0's format (UTC, microseconds).
_BOUND_EXPR = (
    "to_char((now() AT TIME ZONE 'utc') - %s::int * interval '1 second', "
    '\'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"\') COLLATE "C"'
)
_BOUND = f"{_UPDATED} <= {_BOUND_EXPR}"
_RECENT_EXPR = _BOUND_EXPR  # the same stamp, further back (reconcile passes lag + RECENT_S)

Row = Sequence[Any]


def _cursor(updated_at: str, native_id: str) -> str:
    return f"{CURSOR_PREFIX}{updated_at}|{native_id}"


def _parse_cursor(cursor: str | None) -> tuple[str, str]:
    """(updated_at, id) of a cursor; ("", nil id) for None or the empty-store cursor "u:|"."""
    if cursor is None:
        return "", NIL_ID
    if not isinstance(cursor, str) or not cursor.startswith(CURSOR_PREFIX) or "|" not in cursor:
        raise ValueError("not a mem0_pgvector cursor")
    updated_at, _, native_id = cursor[len(CURSOR_PREFIX) :].rpartition("|")
    if not native_id and not updated_at:
        return "", NIL_ID
    try:
        return updated_at, str(uuid.UUID(native_id))
    except ValueError:
        raise ValueError("not a mem0_pgvector cursor") from None


def _uuid(native_id: object) -> str | None:
    try:
        return str(uuid.UUID(str(native_id))) if isinstance(native_id, str) else None
    except ValueError:
        return None


@register
class Mem0PgvectorConnector(Connector):
    name = "mem0_pgvector"
    kind = "mem0"
    backend = "pgvector"
    store_lib = "mem0ai>=2,<3"
    credentials_read = "postgres SELECT-only role with default_transaction_read_only"
    # reconcile is how this connector sees deletes (polling by updated_at cannot): every 5 min, so a
    # direct delete is flagged in minutes (platform task 1ed452c7). A run is id-only (pages of ids,
    # full rows only for unknown ids); memvoy-data stretches the interval when a run takes over half.
    limits = {"poll_interval_s": 60, "reconcile_interval_s": 300, "max_rows_per_s": 2000}

    _conn: psycopg.Connection[Any] | None = None
    _can_write: bool | None = None  # checked on each new connection; None until then or on a check error
    _sent_can_write: bool | None | str = "unsent"  # the value in the last manifest the host was given
    _side_builders: dict[str, Builder] | None = None
    _entity_digests: dict[str, int] | None = None  # entity id -> payload digest of the last pass
    _messages_sent: frozenset[str] = frozenset()  # id hashes of messages sent and still there
    # id hash -> (monotonic time, raw updated_at) of the last resend of a row the poll cannot see
    _unpollable_sent: dict[str, tuple[float, str | None]] | None = None

    def make_builder(self) -> Builder:
        raw = self.config.get("store_ref")
        override = None
        if raw is not None:
            override = _storeref.parse_override(raw) if isinstance(raw, str) else None
            if override is None:
                raise ValueError("store_ref is not a valid store ref override")
        ref = _storeref.store_ref("pgvector", self.config, self.hasher, override)
        return Builder(self.hasher, "mem0", ref)

    def capabilities(self) -> Capabilities:
        return Capabilities(
            history=self._history_mode(),
            change_detection="poll_updated_at",
            read_events=False,
            history_purge=False,
            native_versions=False,
            multi_get=True,
            credential_can_write=self._credential_can_write(),
        )

    def side_copies(self) -> Sequence[SideCopy]:
        """Mem0 2.x keeps memory text outside the collection: entity names in `<collection>_entities`,
        old and new text in the history file's `history` table, and the conversation in its `messages`
        table. Reconcile reads all three (history and messages when the history file is readable), and
        `probe` counts what is left of some memories and subjects in each, read-only (plan and prove).
        None is marked checked until the verify job (PP4) runs the probe, so a deletion receipt never
        claims more than was checked."""
        history = self._history_mode() == "full"
        return (
            SideCopy("entities", readable=True, checked=False),
            SideCopy("history", readable=history, checked=False),
            SideCopy("messages", readable=history, checked=False),
        )

    def probe(
        self,
        memory_ids: Iterable[str],
        scopes: Iterable[Mapping[str, str]] = (),
        sides: Iterable[str] | None = None,
    ) -> dict[str, probe_mod.SideProbe]:
        """What is left of `memory_ids` (collection UUIDs, side prefixes stripped) and of the subject
        `scopes` in each side copy (`memvoy_connectors.mem0_probe`), read-only. The memories themselves
        are read with `get_many`. `sides` limits the probe to those side copies (default: all), so each
        can be probed with its own scopes. Bad inputs raise; a side copy that cannot be read is its error
        class."""
        ids, subject = probe_mod.memory_ids(memory_ids), probe_mod.subject_scopes(scopes)
        wanted = probe_mod.side_names(sides)
        path = self._history_path()
        runs = {
            side_mod.ENTITIES: lambda: self._probe_entities(ids, subject),
            side_mod.HISTORY: lambda: probe_mod.probe_file(path, side_mod.HISTORY, ids, subject),
            side_mod.MESSAGES: lambda: probe_mod.probe_file(path, side_mod.MESSAGES, ids, subject),
        }
        return {side: probe_mod.guard(side, runs[side]) for side in wanted}

    def subject_values(
        self,
        sides: Iterable[str] | None = None,
        max_rows: int = probe_mod.MAX_ROWS,
        max_values: int = probe_mod.MAX_VALUES,
    ) -> dict[str, probe_mod.SideValues]:
        """The distinct subject-scope values each side copy holds, per key its selection reads
        (`mem0_probe.SideValues`), read-only: verify resolves an erasure's keyed hashes against them
        (plan and prove PP4b). Plaintext: never log or return the values."""
        wanted = probe_mod.side_names(sides)
        path = self._history_path()
        runs = {
            side_mod.ENTITIES: lambda: self._entity_values(max_rows, max_values),
            side_mod.HISTORY: lambda: probe_mod.file_values(path, side_mod.HISTORY, max_rows, max_values),
            side_mod.MESSAGES: lambda: probe_mod.file_values(path, side_mod.MESSAGES, max_rows, max_values),
        }
        return {side: probe_mod.guard_values(side, runs[side]) for side in wanted}

    def _entity_values(self, max_rows: int, max_values: int) -> probe_mod.SideValues:
        collection = _storeref.collection_name(self.config, "pgvector")
        try:
            conn = self._connection()
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                return probe_mod.entity_values(cur, collection, max_rows, max_values)
        except Exception:
            self.close()  # a broken connection is replaced on the next call
            raise

    def _probe_entities(self, ids: list[str], subject: list[dict[str, str]]) -> probe_mod.SideProbe:
        collection = _storeref.collection_name(self.config, "pgvector")
        try:
            conn = self._connection()
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                return probe_mod.probe_entities(cur, collection, ids, subject)
        except Exception:
            self.close()  # a broken connection is replaced on the next call
            raise

    # ---- database ------------------------------------------------------------------------------

    def _table(self) -> psycopg.sql.Identifier:
        from psycopg import sql

        return sql.Identifier(_storeref.collection_name(self.config, "pgvector"))

    def _connection(self) -> psycopg.Connection[Any]:
        import psycopg

        if self._conn is None or self._conn.closed:
            conninfo = self._credentials.get("conninfo")
            if not isinstance(conninfo, str) or not conninfo:
                raise ValueError("ro_credentials need a conninfo")
            conn = psycopg.connect(
                conninfo, connect_timeout=CONNECT_TIMEOUT_S, application_name="memvoy-connector"
            )
            conn.read_only = True  # every query runs in BEGIN READ ONLY (works behind PgBouncer too)
            self._can_write = self._check_can_write(conn)
            self._conn = conn
        return self._conn

    def _credential_can_write(self) -> bool | None:
        """The database check, or true when the history file is writable by this process (Memvoy reads
        it too, so a writable mount could be written). No I/O beyond a permission check."""
        path = self.config.get("history_db_path")
        if isinstance(path, str) and os.path.isabs(path) and os.access(path, os.W_OK):
            return True
        return self._can_write

    def observe_store(self) -> Iterator[Observation]:
        """As the contract's, after connecting first, so the manifest carries the credential check (a
        failed connect leaves it unknown; discover() reports the failure)."""
        try:
            self._connection()
        except Exception:  # noqa: BLE001, S110 - reported by discover() below
            pass
        self._sent_can_write = self._credential_can_write()
        yield from super().observe_store()

    def _manifest_if_changed(self) -> list[Observation]:
        """A fresh store.observed manifest when the credential check changed since the last one the host
        sent (a reconnect after the customer narrowed or swapped the grant)."""
        now = self._credential_can_write()
        if self._sent_can_write == "unsent" or now == self._sent_can_write:
            return []
        self._sent_can_write = now
        return [self.builder.store_observed(manifest=self.manifest())]

    def _check_can_write(self, conn: psycopg.Connection[Any]) -> bool | None:
        """Whether the role could write the collection or its entity table (INSERT, UPDATE, DELETE or
        TRUNCATE on the table, or INSERT or UPDATE on any of its columns), read in a read-only
        transaction. None when the collection is not found or the check fails: unknown, never "cannot
        write"."""
        collection = _storeref.collection_name(self.config, "pgvector")
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                cur.execute(
                    "SELECT count(*), COALESCE(bool_or(has_table_privilege(t.oid, "
                    "'INSERT, UPDATE, DELETE, TRUNCATE') OR has_any_column_privilege(t.oid, "
                    "'INSERT, UPDATE')), false) "
                    "FROM pg_class m JOIN pg_class t ON t.relnamespace = m.relnamespace "
                    "AND t.relname IN (%s, %s) WHERE m.oid = to_regclass(quote_ident(%s))",
                    [collection, collection + side_mod.ENTITY_SUFFIX, collection],
                )
                row = cur.fetchone()
        except Exception:  # noqa: BLE001 - unknown; the next query reports a broken connection
            return None
        return bool(row[1]) if row is not None and row[0] else None

    def _lag(self) -> int:
        lag = self.config.get("poll_lag_s", POLL_LAG_S)
        if isinstance(lag, bool) or not isinstance(lag, int) or not 0 <= lag <= MAX_POLL_LAG_S:
            raise ValueError("poll_lag_s must be an integer from 0 to 3600")
        return lag

    def _query(
        self, query: str, params: Sequence[object] = (), table: psycopg.sql.Identifier | None = None
    ) -> list[Row]:
        from psycopg import sql

        statement = sql.SQL(query).format(table=table if table is not None else self._table())
        try:
            conn = self._connection()
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                cur.execute(statement, params)
                return list(cur.fetchall())
        except Exception:
            self.close()  # a broken connection is replaced on the next call
            raise

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()

    # ---- reads ---------------------------------------------------------------------------------

    @staticmethod
    def _record(row: Row) -> Record | None:
        native_id, text, updated_at, author = row[0], row[1], row[2], row[3]
        if not isinstance(text, str):
            return None  # not a Mem0 memory row
        scope = {k: v for k, v in zip(SCOPE_KEYS, row[4:], strict=True) if isinstance(v, str)}
        return Record(str(native_id), text, None, updated_at, author, scope)

    def _observe(self, rows: list[Row], observation: ObservationMode) -> list[Observation]:
        out: list[Observation] = []
        for row in rows:
            record = self._record(row)
            if record is not None:
                out.append(
                    self.builder.version_observed(
                        record,
                        observation=observation,
                        precision="coarse",
                        history=self._history_mode(),
                    )
                )
        return out

    def discover(self) -> list[ScopeInfo]:
        """One scope per distinct (user_id, agent_id, run_id) combination, so scopes partition the
        table and a snapshot of every scope reads each memory once."""
        keys = ", ".join(f"payload->>'{k}'" for k in SCOPE_KEYS)
        rows = self._query(f"SELECT {keys}, count(*) FROM {{table}} GROUP BY 1, 2, 3 ORDER BY 1, 2, 3")
        if rows:  # one row per scope; the aggregate itself is one statement under statement_timeout
            self.throttle(len(rows))
        return [
            ScopeInfo({k: v for k, v in zip(SCOPE_KEYS, row[:3], strict=True) if v is not None}, int(row[3]))
            for row in rows
        ]

    def snapshot_all(self) -> Iterator[Observation]:
        """The whole table in one keyset scan by id (design 10.3)."""
        return self._scan("TRUE", [])

    def snapshot(self, scope: ScopeInfo) -> Iterator[Observation]:
        """Keyset scan by id over the rows of exactly this scope (one pass over the table per scope;
        the host's fresh snapshot uses `snapshot_all`)."""
        where: list[str] = []
        params: list[object] = []
        for key in SCOPE_KEYS:
            value = scope.native.get(key)
            if value is None:
                where.append(f"payload->>'{key}' IS NULL")
            else:
                where.append(f"payload->>'{key}' = %s")
                params.append(value)
        return self._scan(" AND ".join(where), params)

    def _scan(self, where: str, params: list[object]) -> Iterator[Observation]:
        query = f"SELECT {_COLUMNS} FROM {{table}} WHERE id > %s::uuid AND {where} ORDER BY id LIMIT {PAGE}"
        last = NIL_ID
        while True:
            rows = self._query(query, [last, *params])
            if rows:
                self.throttle(len(rows))
                yield from self._observe(rows, "snapshot")
                last = str(rows[-1][0])
            if len(rows) < PAGE:
                return

    def start_cursor(self) -> str:
        rows = self._query(
            f"SELECT {_UPDATED}, id FROM {{table}} WHERE {_BOUND} ORDER BY 1 DESC, 2 DESC LIMIT 1",
            [self._lag()],
        )
        return _cursor(rows[0][0], str(rows[0][1])) if rows else _cursor("", "")

    def changes(self, cursor: str | None) -> ChangeBatch:
        """Rows whose (updated_at, id) is after the cursor, oldest first. The host backs off the poll
        interval when a poll is slow; the connector never sleeps."""
        updated_at, last_id = _parse_cursor(cursor)
        rows = self._query(
            f"SELECT {_COLUMNS} FROM {{table}} "
            f"WHERE ({_UPDATED}, id) > (%s, %s::uuid) AND {_BOUND} ORDER BY {_UPDATED}, id LIMIT {PAGE}",
            [updated_at, last_id, self._lag()],
        )
        if rows:
            self.throttle(len(rows))
        next_cursor = _cursor(rows[-1][2], str(rows[-1][0])) if rows else cursor or _cursor("", "")
        observations = self._manifest_if_changed() + self._observe(rows, "poll")
        return ChangeBatch(observations, next_cursor, [], len(rows) == PAGE)

    # ---- reconcile (design 10.5) ----------------------------------------------------------------

    def reconcile(self, known: Mapping[str, str], cursor: str | None = None) -> Iterator[Observation | Pause]:
        started = datetime.now(timezone.utc)
        valid: dict[str, str] = {}  # the collection's known ids
        side_known: dict[str, dict[str, str]] = {side: {} for side in side_mod.SIDES}
        for id_hash, value in known.items():
            if isinstance(value, str) and self._native_hash(value) == id_hash:
                side = side_mod.side_of(value)
                (valid if side is None else side_known[side])[id_hash] = value
        observed = {v for v in known.values() if isinstance(v, str)}  # plain ids, under any key
        seen: set[str] = set()
        rows_seen = missed = 0
        last = NIL_ID
        lag = self._lag()
        now = time.monotonic()
        resent = self._unpollable_sent or {}
        unpollable: dict[str, tuple[float, str | None]] = {}  # this pass's rows the poll cannot see
        passed_params: list[object]
        if cursor is None:
            passed_expr, passed_params = f"{_UPDATED} <= {_RECENT_EXPR}", [lag + RECENT_S]
        else:
            passed_expr, passed_params = f"({_UPDATED}, id) <= (%s, %s::uuid)", list(_parse_cursor(cursor))
        page_query = (
            f"SELECT id, {_UPDATED} <= {_BOUND_EXPR}, {_UPDATED} <= {_BOUND_EXPR}, {passed_expr}, "
            f"payload->>'updated_at' FROM {{table}} WHERE id > %s::uuid ORDER BY id LIMIT {PAGE}"
        )
        try:
            while True:
                rows = self._query(page_query, [lag, -SKEW_S, *passed_params, last])
                if rows:
                    self.throttle(len(rows))
                send: list[str] = []
                # pollable: at or before the bound now. eventual: a later poll reads it once the bound
                # passes its stamp (the bound only grows). NULL compares as None: neither.
                for native_id, pollable, eventual, passed, stamp in rows:
                    nid = str(native_id)
                    h = self._native_hash(nid)
                    if h is not None:
                        seen.add(h)
                    unknown = h is None or h not in valid
                    if not pollable and h is not None:
                        prev = resent.get(h)
                        if (
                            prev is not None
                            and not unknown
                            and prev[1] == stamp
                            and now - prev[0] < UNPOLLABLE_RESEND_S
                        ):
                            unpollable[h] = prev  # sent within the day with this stamp
                        else:
                            send.append(nid)
                            unpollable[h] = (now, stamp)
                    elif unknown:
                        send.append(nid)
                    if unknown and nid not in observed and (passed or not eventual):
                        missed += 1
                rows_seen += len(rows)
                if send:
                    yield from self._observe(self._rows(send), "reconcile")
                yield PAUSE  # after the page's sends; each page is its own transaction
                if len(rows) < PAGE:
                    break
                last = str(rows[-1][0])
        except Exception as exc:
            self._unpollable_sent = {**resent, **unpollable}  # what this pass sent before it failed
            yield self.builder.reconcile_done(
                started_at=started,
                ended_at=datetime.now(timezone.utc),
                seen=rows_seen,
                absent=0,
                error=exc,
            )
            raise
        self._unpollable_sent = unpollable  # rows now pollable or gone are dropped
        absent = [v for h, v in valid.items() if h not in seen]
        for value in absent:
            yield self.builder.record_absent(value, observation="reconcile")
        ended = datetime.now(timezone.utc)
        if missed:
            yield self.builder.gap("poll_window", count_exact=missed, time_to=ended)
        yield self.builder.reconcile_done(
            started_at=started, ended_at=ended, seen=rows_seen, absent=len(absent)
        )
        yield from self._reconcile_sides(side_known, seen)

    def _native_hash(self, value: str) -> str | None:
        try:
            return self.builder.native(value)["h"]
        except ValueError:
            return None

    def _rows(self, ids: list[str]) -> list[Row]:
        rows = self._query(f"SELECT {_COLUMNS} FROM {{table}} WHERE id = ANY(%s::uuid[]) ORDER BY id", [ids])
        self.throttle(len(rows))
        return rows

    # ---- side copies (Mem0 gaps G2, memvoy#108) ----------------------------------------------------

    def _side_builder(self, side: str) -> Builder:
        if self._side_builders is None:
            main = self.builder.store["ref"]
            self._side_builders = {
                s: Builder(self.hasher, kind, _storeref.side_ref(kind, main), side_of=main)
                for s, kind in side_mod.SIDE_KIND.items()
            }
        return self._side_builders[side]

    def _entity_name(self) -> str:
        return _storeref.collection_name(self.config, "pgvector") + side_mod.ENTITY_SUFFIX

    def _reconcile_sides(
        self, side_known: Mapping[str, Mapping[str, str]], main_seen: set[str]
    ) -> Iterator[Observation | Pause]:
        """One pass per side copy after the collection's pass: version.observed(reconcile) for rows not
        known yet (entities: also for rows whose payload changed since this process last sent them),
        record.absent for known ids gone, then that side store's reconcile.done. A side copy that is
        not there and never was is skipped silently; one whose ids were seen before but that is gone or
        unreadable, or one without the pinned columns, gets reconcile.done(status error) and no
        absences. A failing side pass never stops the next one.

        Messages are the exception: Mem0 keeps only the last 10 per scope and deletes the rest on each
        add, so a message going away is normal churn, not a delete. The messages pass sends no
        record.absent, and its observations carry no id hash, so the host never keeps message ids
        (they would pile up with nothing to remove them). This process remembers which messages it
        sent; after a restart the current ones (at most 10 per scope) are sent once again."""
        passes: tuple[tuple[str, Callable[..., Generator[Observation | Pause, None, bool]]], ...] = (
            (side_mod.ENTITIES, self._entity_pass),
            (side_mod.HISTORY, self._file_pass),
            (side_mod.MESSAGES, self._file_pass),
        )
        scopes: list[set[tuple[object, ...]]] = []  # the collection's scopes, read once when needed
        for side, run in passes:
            builder = self._side_builder(side)
            known = side_known[side]
            if side == side_mod.MESSAGES:
                known = {**known, **dict.fromkeys(self._messages_sent, "")}
            started = datetime.now(timezone.utc)
            seen: set[str] = set()
            counts = [0]
            try:
                present = yield from run(side, known, seen, counts, main_seen, scopes)
                if not present:
                    if known:
                        raise side_mod.SideStoreMissing()
                    continue
            except Exception as exc:  # noqa: BLE001 - reported on that side store's reconcile.done
                yield builder.reconcile_done(
                    started_at=started,
                    ended_at=datetime.now(timezone.utc),
                    seen=counts[0],
                    absent=0,
                    error=exc,
                )
                continue
            absent = [] if side == side_mod.MESSAGES else [v for h, v in known.items() if h not in seen]
            for value in absent:
                yield builder.record_absent(value, observation="reconcile")
            yield builder.reconcile_done(
                started_at=started, ended_at=datetime.now(timezone.utc), seen=counts[0], absent=len(absent)
            )

    def _side_hash(self, side: str, store_id: str) -> tuple[str, str] | None:
        value = side_mod.PREFIX[side] + store_id
        try:
            return value, self._side_builder(side).native(value)["h"]
        except ValueError:
            return None

    def _entity_pass(
        self,
        side: str,
        known: Mapping[str, str],
        seen: set[str],
        counts: list[int],
        main_seen: set[str],
        scopes: list[set[tuple[object, ...]]],
    ) -> Generator[Observation | Pause, None, bool]:
        from psycopg import sql

        # The entity table lives in the collection table's schema (Mem0 copies the collection's config).
        info = self._query(
            "SELECT e.oid IS NOT NULL, n.nspname, "
            "e.oid IS NOT NULL AND has_table_privilege(e.oid, 'SELECT'), "
            "ARRAY(SELECT attname || ' ' || format_type(atttypid, NULL) FROM pg_attribute "
            "WHERE attrelid = e.oid AND attnum > 0 AND NOT attisdropped) "
            "FROM pg_class m JOIN pg_namespace n ON n.oid = m.relnamespace "
            "LEFT JOIN pg_class e ON e.relnamespace = m.relnamespace AND e.relname = %s "
            "WHERE m.oid = to_regclass(quote_ident(%s))",
            [self._entity_name(), _storeref.collection_name(self.config, "pgvector")],
        )
        if not info or not info[0][0]:
            return False
        _, schema, granted, columns = info[0]
        table = sql.Identifier(schema, self._entity_name())
        if not granted:
            raise side_mod.SideStoreMissing()  # the read-only role needs SELECT on the entity table too
        if not {"id uuid", "payload jsonb"} <= set(columns or ()):
            raise side_mod.SideSchemaUnknown()
        digests: dict[str, int] = {}
        sent = self._entity_digests or {}
        last = NIL_ID
        while True:
            rows = self._query(
                "SELECT id, hashtextextended(payload::text, 0) FROM {table} "
                f"WHERE id > %s::uuid ORDER BY id LIMIT {PAGE}",
                [last],
                table,
            )
            if rows:
                self.throttle(len(rows))
            send: list[str] = []
            for native_id, digest in rows:
                nid = str(native_id)
                pair = self._side_hash(side, nid)
                if pair is None:
                    continue
                seen.add(pair[1])
                digests[nid] = digest
                if pair[1] not in known or sent.get(nid) != digest:
                    send.append(nid)
            counts[0] += len(rows)
            if send:
                yield from self._entity_observations(send, table)
            yield PAUSE
            if len(rows) < PAGE:
                break
            last = str(rows[-1][0])
        self._entity_digests = digests  # a restart forgets them: every entity is sent once again
        return True

    def _entity_observations(self, ids: list[str], table: psycopg.sql.Identifier) -> Iterator[Observation]:
        keys = ", ".join(f"payload->>'{k}'" for k in SCOPE_KEYS)
        rows = self._query(
            f"SELECT id, payload->>'data', payload->'linked_memory_ids', {keys} FROM {{table}} "
            "WHERE id = ANY(%s::uuid[]) ORDER BY id",
            [ids],
            table,
        )
        self.throttle(len(rows))
        builder = self._side_builder(side_mod.ENTITIES)
        for row in rows:
            native_id, text, linked = str(row[0]), row[1], row[2]
            if not isinstance(text, str):
                continue  # not a Mem0 entity row
            scope = {k: v for k, v in zip(SCOPE_KEYS, row[3:], strict=True) if isinstance(v, str)}
            linked_ids = [u for u in map(_uuid, linked if isinstance(linked, list) else []) if u is not None]
            record = Record(side_mod.PREFIX[side_mod.ENTITIES] + native_id, text, scope=scope)
            yield builder.version_observed(
                record, observation="reconcile", precision="coarse", history="none", derived_from=linked_ids
            )

    def _file_pass(
        self,
        side: str,
        known: Mapping[str, str],
        seen: set[str],
        counts: list[int],
        main_seen: set[str],
        scopes: list[set[tuple[object, ...]]],
    ) -> Generator[Observation | Pause, None, bool]:
        """history or messages. A row not known yet is sent only when it belongs to this collection: a
        history row of a memory the collection's pass just saw, a message of a scope the collection
        has. A history file shared by several collections is thus not attributed to each of them."""
        path = self._history_path()
        if path is None:
            return False
        file = side_mod.HistoryFile(path)
        try:
            if not file.has(side):
                return False
        except side_mod.SideStoreMissing:
            return False  # the caller reports it if ids of this side were seen before
        except sqlite3.Error:
            raise side_mod.SideStoreMissing() from None
        kept: set[str] = set()  # known or sent, and still there
        last = ""
        while True:
            try:
                rows = file.page(side, last, PAGE)
            except sqlite3.Error:
                raise side_mod.SideStoreMissing() from None
            if rows:
                self.throttle(len(rows))
            send: list[str] = []
            for store_id, key in rows:
                if not isinstance(store_id, str):
                    continue
                pair = self._side_hash(side, store_id)
                if pair is None:
                    continue
                seen.add(pair[1])
                if pair[1] in known:
                    kept.add(pair[1])
                elif self._belongs(side, key, main_seen, scopes):
                    send.append(store_id)
                    kept.add(pair[1])
            counts[0] += len(rows)
            if send:
                try:
                    full = file.rows(side, send)
                except sqlite3.Error:
                    raise side_mod.SideStoreMissing() from None
                self.throttle(len(full))
                yield from self._file_observations(side, full)
            yield PAUSE
            if len(rows) < PAGE:
                break
            last = str(rows[-1][0])
        if side == side_mod.MESSAGES:
            self._messages_sent = frozenset(kept)
        return True

    def _belongs(
        self, side: str, key: object, main_seen: set[str], scopes: list[set[tuple[object, ...]]]
    ) -> bool:
        if side == side_mod.HISTORY:
            memory_id = _uuid(key)
            return memory_id is not None and self._native_hash(memory_id) in main_seen
        scope = side_mod.parse_session_scope(key)
        if scope is None:
            return False
        if not scopes:
            cols = ", ".join(f"payload->>'{k}'" for k in SCOPE_KEYS)
            scopes.append({tuple(r) for r in self._query(f"SELECT DISTINCT {cols} FROM {{table}}")})
        return side_mod.scope_key(scope) in scopes[0]

    def _file_observations(self, side: str, rows: list[Row]) -> Iterator[Observation]:
        builder = self._side_builder(side)
        prefix = side_mod.PREFIX[side]
        for row in rows:
            if side == side_mod.HISTORY:
                store_id, memory_id, new, old, updated_at, created_at = row
                text = new if isinstance(new, str) else old  # a delete keeps the text in old_memory
                record = Record(
                    prefix + store_id, text if isinstance(text, str) else "", None, updated_at or created_at
                )
                linked = [m for m in (_uuid(memory_id),) if m is not None]
                yield builder.version_observed(
                    record, observation="reconcile", precision="coarse", history="none", derived_from=linked
                )
            else:
                store_id, session_scope, content, created_at = row
                scope = side_mod.parse_session_scope(session_scope) or {}
                text = content if isinstance(content, str) else ""
                record = Record(prefix + store_id, text, None, created_at, None, scope)
                obs = builder.version_observed(
                    record, observation="reconcile", precision="coarse", history="none"
                )
                yield Observation(obs.kind, obs.event)  # no id hash: the host does not keep message ids

    # ---- history file (design 10.3: get_version) --------------------------------------------------

    def _history_path(self) -> str | None:
        path = self.config.get("history_db_path")
        if path is None:
            return None
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("history_db_path must be an absolute path")
        return path

    def _history_mode(self) -> History:
        path = self._history_path()
        if path is None:
            return "none"
        return "full" if os.access(path, os.R_OK) else "partial"

    def get_version(self, native_id: str, ref: str) -> Record | None:
        """The version recorded by Mem0's history row `ref` (its id) for this memory; None when there is
        no such row, it is a delete, or the history file cannot be read."""
        path = self._history_path()
        if path is None or not isinstance(ref, str) or not isinstance(native_id, str):
            return None
        try:
            conn = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=HISTORY_TIMEOUT_S)
        except sqlite3.Error:
            return None
        try:
            row = conn.execute(
                "SELECT new_memory, updated_at, created_at, actor_id FROM history "
                "WHERE id = ? AND memory_id = ? AND COALESCE(is_deleted, 0) = 0",
                (ref, native_id),
            ).fetchone()
        except sqlite3.Error:
            return None
        finally:
            conn.close()
        if row is None or not isinstance(row[0], str):
            return None
        return Record(native_id, row[0], ref, row[1] or row[2], row[3])

    def find_version(self, native_id: str, match: Callable[[str], bool]) -> Record | None:
        """The newest text this memory held in Mem0's history file that `match` accepts: each row's
        new_memory, then its old_memory (a DELETE row keeps the last text there, which a recreate
        needs), rows newest first. None when nothing matches or the file cannot be read. No version
        ref is returned: an old_memory match names no row's own version."""
        path = self._history_path()
        if path is None or not isinstance(native_id, str):
            return None
        try:
            conn = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=HISTORY_TIMEOUT_S)
        except sqlite3.Error:
            return None
        try:
            rows = conn.execute(
                "SELECT new_memory, old_memory, updated_at, created_at, actor_id FROM history "
                # Mem0 writes every row of a memory with the memory's created_at; only updated_at is
                # the event time (NULL on ADD, so last in DESC). Mem0's get_history sorts the same way.
                "WHERE memory_id = ? ORDER BY created_at DESC, DATETIME(updated_at) DESC, id DESC",
                (native_id,),
            ).fetchall()
        except sqlite3.Error:
            return None
        finally:
            conn.close()
        for new, old, updated, created, actor in rows:
            for text in (new, old):
                if isinstance(text, str) and text and match(text):
                    return Record(native_id, text, None, updated or created, actor)
        return None

    def get(self, native_id: str) -> Record | None:
        return self.get_many([native_id]).get(native_id)

    def get_many(self, native_ids: list[str]) -> dict[str, Record]:
        wanted: dict[str, list[str]] = {}
        for native_id in native_ids:
            norm = _uuid(native_id)
            if norm is not None:
                wanted.setdefault(norm, []).append(native_id)
        out: dict[str, Record] = {}
        ids = list(wanted)
        for start in range(0, len(ids), PAGE):
            rows = self._query(
                f"SELECT {_COLUMNS} FROM {{table}} WHERE id = ANY(%s::uuid[])", [ids[start : start + PAGE]]
            )
            self.throttle(len(rows))
            for row in rows:
                record = self._record(row)
                if record is not None:
                    for asked in wanted[record.native_id]:
                        out[asked] = record
        return out
