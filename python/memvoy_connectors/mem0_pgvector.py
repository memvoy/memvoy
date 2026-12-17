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
- `version.observed(observation="reconcile")` for a row not in `known` (never observed) and for a row
  the poll cannot see (stamp above the bound: future, not ISO, lower-case "t", or null), every time;
- `record.absent` for a known id no longer in the table (only entries whose hash matches this
  connector's key, so a key change never turns into false deletes);
- `gap(poll_window, count_exact)` counting rows that were missed, not merely not polled yet: unknown rows
  the poll cannot see, and unknown rows the poll has already passed. With the host's committed poll
  `cursor` (from the same state as `known`), "passed" means at or before the cursor, so a backlog the next
  polls will read is not counted. Without it, it means stamped more than `RECENT_S` before the bound,
  which over-counts while the poll is more than `RECENT_S` behind: a host without the cursor should skip
  reconcile while `changes()` reports more pages. A row whose plain id is in `known` under another key
  (a key change) was observed: it is resent, which re-keys it, but never counted;
- `reconcile.done` with the rows seen and absences (status "error" and the class name if the pass fails).
A known row whose change committed later than `poll_lag_s` after its stamp is not detected: the state
keeps no content hashes. Text is read only for rows sent, hashed, and dropped. A pass holds one id hash
per row (about 100 B each) to find absences.
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from collections.abc import Iterator, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from memvoy import _storeref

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
            restore=False,
            erase=False,
            multi_get=True,
        )

    def side_copies(self) -> Sequence[SideCopy]:
        """Mem0 2.x keeps memory text outside the collection: entity names in `<collection>_entities`
        (when its graph/entity feature is on), old and new text in the history file's `history` table,
        and the conversation in its `messages` table. None is erased and re-checked yet, so a deletion
        receipt names all three as not verified; history is readable when the history file is."""
        history = self._history_mode() == "full"
        return (
            SideCopy("entities", readable=False, checked=False),
            SideCopy("history", readable=history, checked=False),
            SideCopy("messages", readable=False, checked=False),
        )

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
            self._conn = conn
        return self._conn

    def _lag(self) -> int:
        lag = self.config.get("poll_lag_s", POLL_LAG_S)
        if isinstance(lag, bool) or not isinstance(lag, int) or not 0 <= lag <= MAX_POLL_LAG_S:
            raise ValueError("poll_lag_s must be an integer from 0 to 3600")
        return lag

    def _query(self, query: str, params: Sequence[object] = ()) -> list[Row]:
        from psycopg import sql

        statement = sql.SQL(query).format(table=self._table())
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
        return ChangeBatch(self._observe(rows, "poll"), next_cursor, [], len(rows) == PAGE)

    # ---- reconcile (design 10.5) ----------------------------------------------------------------

    def reconcile(self, known: Mapping[str, str], cursor: str | None = None) -> Iterator[Observation | Pause]:
        started = datetime.now(timezone.utc)
        valid = {h: v for h, v in known.items() if isinstance(v, str) and self._native_hash(v) == h}
        observed = {v for v in known.values() if isinstance(v, str)}  # plain ids, under any key
        seen: set[str] = set()
        rows_seen = missed = 0
        last = NIL_ID
        lag = self._lag()
        passed_params: list[object]
        if cursor is None:
            passed_expr, passed_params = f"{_UPDATED} <= {_RECENT_EXPR}", [lag + RECENT_S]
        else:
            passed_expr, passed_params = f"({_UPDATED}, id) <= (%s, %s::uuid)", list(_parse_cursor(cursor))
        page_query = (
            f"SELECT id, {_UPDATED} <= {_BOUND_EXPR}, {passed_expr} FROM {{table}} "
            f"WHERE id > %s::uuid ORDER BY id LIMIT {PAGE}"
        )
        try:
            while True:
                rows = self._query(page_query, [lag, *passed_params, last])
                if rows:
                    self.throttle(len(rows))
                send: list[str] = []
                for native_id, pollable, passed in rows:
                    nid = str(native_id)
                    h = self._native_hash(nid)
                    if h is not None:
                        seen.add(h)
                    unknown = h is None or h not in valid
                    if unknown or not pollable:
                        send.append(nid)
                    if unknown and nid not in observed and (passed or not pollable):
                        missed += 1
                rows_seen += len(rows)
                if send:
                    yield from self._observe(self._rows(send), "reconcile")
                yield PAUSE  # after the page's sends; each page is its own transaction
                if len(rows) < PAGE:
                    break
                last = str(rows[-1][0])
        except Exception as exc:
            yield self.builder.reconcile_done(
                started_at=started,
                ended_at=datetime.now(timezone.utc),
                seen=rows_seen,
                absent=0,
                error=exc,
            )
            raise
        absent = [v for h, v in valid.items() if h not in seen]
        for value in absent:
            yield self.builder.record_absent(value, observation="reconcile")
        ended = datetime.now(timezone.utc)
        if missed:
            yield self.builder.gap("poll_window", count_exact=missed, time_to=ended)
        yield self.builder.reconcile_done(
            started_at=started, ended_at=ended, seen=rows_seen, absent=len(absent)
        )

    def _native_hash(self, value: str) -> str | None:
        try:
            return self.builder.native(value)["h"]
        except ValueError:
            return None

    def _rows(self, ids: list[str]) -> list[Row]:
        rows = self._query(f"SELECT {_COLUMNS} FROM {{table}} WHERE id = ANY(%s::uuid[]) ORDER BY id", [ids])
        self.throttle(len(rows))
        return rows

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
