"""Erase and re-check Mem0's side copies (Mem0 gaps G3; design 10.1 `ConnectorWriter.erase`/`probe`, F16).

Mem0 2.2.1 keeps memory content outside the collection table (see `memvoy_connectors.mem0_side`). An
erasure that deletes only the collection rows leaves it there, so memvoy-executor calls this writer for
the side copies of a `mem0_pgvector` store, then re-checks them with `probe`. A row is in a subject
scope (a dict over user_id/agent_id/run_id) when it carries all of the dict's keys with those values.
- entities (`<collection>_entities`): Mem0's own rule for a deleted memory, drop its id from
  `linked_memory_ids` and delete the entity row when the list is empty; and delete every entity row
  in a subject scope (entity names about the subject).
- history (history file `history`), when `purge_history`: every row of an erased memory id (Mem0's own
  delete keeps them, and even adds a DELETE row holding the last text), and every row whose `actor_id`
  is a subject `user_id` (Mem0's attributed_to names a person; an agent id is not matched, so erasing one
  user's scope with an agent never touches other users' rows attributed to that agent). Without
  `purge_history` they are counted and kept.
- messages (history file `messages`): every row whose session scope is in a subject scope. Messages have
  no memory link, so with no subject scope nothing is selected and they are reported kept.
Each side copy is one transaction, so a crash leaves all or nothing, and running it again is harmless
(resumable).

Inputs are plain values held by the executor: collection memory ids (UUIDs, without the side prefixes;
`memvoy_connectors.mem0_side.strip` maps a side native id back) and the subject scopes. Results carry
counts and an error class only, never ids or text.

`config` is the `mem0_pgvector` connector's config (collection address, `history_db_path`).
`write_credentials["conninfo"]` is a libpq string for a role that may UPDATE and DELETE the entity table;
a read-only session (`default_transaction_read_only` on, as the connector's role is set up) is refused
before any write. The history file is opened read-write and never created.
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from memvoy import _storeref
from memvoy_connectors import mem0_side as side_mod
from memvoy_connectors.mem0_side import ENTITIES, HISTORY, MESSAGES, SIDES

if TYPE_CHECKING:
    import psycopg

Status = Literal["erased", "kept", "clean", "remaining", "absent", "unconfigured", "error"]

CONNECT_TIMEOUT_S = 10
STATEMENT_TIMEOUT_MS = 25_000
HISTORY_TIMEOUT_S = 5
CHUNK = 500  # ids per SQLite statement (under SQLITE_MAX_VARIABLE_NUMBER everywhere)

# Entity rows: linked_memory_ids as a JSON array (anything else counts as empty), compared lower-case
# (Mem0 writes str(uuid); the connector reads upper-case ids too).
_LINKED = (
    "(CASE WHEN jsonb_typeof(payload->'linked_memory_ids') = 'array' "
    "THEN payload->'linked_memory_ids' ELSE '[]'::jsonb END)"
)
_LINKS_ERASED = (
    f"EXISTS (SELECT 1 FROM jsonb_array_elements_text({_LINKED}) l WHERE lower(l) = ANY(%(ids)s::text[]))"
)
_REST = (
    f"(SELECT COALESCE(jsonb_agg(l), '[]'::jsonb) FROM jsonb_array_elements({_LINKED}) l "
    "WHERE NOT COALESCE(lower(l #>> '{{}}') = ANY(%(ids)s::text[]), false))"
)
_SUBJECT = "payload @> ANY(%(scopes)s::jsonb[])"  # carries every key of one scope, with its value
_ENTITY_DELETE = f"DELETE FROM {{table}} WHERE {_SUBJECT} OR ({_LINKS_ERASED} AND {_REST} = '[]'::jsonb)"
_ENTITY_UPDATE = (
    f"UPDATE {{table}} SET payload = jsonb_set(payload, '{{{{linked_memory_ids}}}}', {_REST}) "
    f"WHERE {_LINKS_ERASED}"
)
_ENTITY_COUNT = f"SELECT count(*) FROM {{table}} WHERE {_SUBJECT} OR {_LINKS_ERASED}"


class ReadOnlyCredential(ValueError):
    """The write credential opens a read-only session: a configuration error, raised before any write."""


def connect_writable(conninfo: str) -> psycopg.Connection[Any]:
    """A connection for the executor's write role. A role whose sessions are read-only (the connector's
    role is set up so) raises ReadOnlyCredential here, before any write."""
    import psycopg

    conn = psycopg.connect(conninfo, connect_timeout=CONNECT_TIMEOUT_S, application_name="memvoy-executor")
    try:
        row = conn.execute("SELECT current_setting('default_transaction_read_only')").fetchone()
        conn.rollback()
    except Exception:
        conn.close()
        raise
    if row is None or row[0] != "off":
        conn.close()
        raise ReadOnlyCredential("write_credentials open a read-only session")
    conn.read_only = False
    return conn


@dataclass(frozen=True)
class SideResult:
    """One side copy's outcome. erase: erased (rows = rows removed or changed), kept (history without
    purge_history, rows = rows left; messages without a subject scope, rows 0), absent, unconfigured,
    error. probe: the same kept for messages, else clean, remaining (rows = rows
    left), absent, unconfigured, error. absent = the table is not there (Mem0 makes the entity table on
    first use); unconfigured = no history file configured. Only clean and absent are verified."""

    side: str
    status: Status
    rows: int = 0
    error_class: str | None = None


def _memory_ids(values: Iterable[str]) -> list[str]:
    out: set[str] = set()
    for value in values:
        try:
            out.add(str(uuid.UUID(value)))  # lower-case canonical; raises on anything else
        except (ValueError, TypeError, AttributeError):
            raise ValueError("memory_ids must be UUIDs (strip side prefixes first)") from None
    return sorted(out)


def _scopes(values: Iterable[Mapping[str, str]]) -> list[dict[str, str]]:
    """Subject scopes: each a non-empty dict over user_id/agent_id/run_id with non-empty string values
    (an empty dict would match every row)."""
    out: list[dict[str, str]] = []
    for value in values:
        if not isinstance(value, Mapping) or not value:
            raise ValueError("scopes must be non-empty dicts over user_id, agent_id, run_id")
        scope = dict(value)
        if not set(scope) <= set(side_mod.SCOPE_KEYS) or not all(
            isinstance(v, str) and v for v in scope.values()
        ):
            raise ValueError("scopes must be non-empty dicts over user_id, agent_id, run_id")
        if scope not in out:
            out.append(scope)
    return out


def _scope_match(scopes: Sequence[Mapping[str, str]]) -> tuple[str, list[object]]:
    """Messages whose Mem0 session scope carries every key of one of `scopes` with its value. The scope
    is "key=value" items joined by `&`, values escaping `%`, `&` and `=`, so "&item&" found inside
    "&<scope>&" is exactly one whole item."""
    terms: list[str] = []
    params: list[object] = []
    for scope in scopes:
        items = []
        for key, value in sorted(scope.items()):
            items.append("instr('&' || session_scope || '&', ?) > 0")
            params.append(
                "&" + key + "=" + value.replace("%", "%25").replace("&", "%26").replace("=", "%3D") + "&"
            )
        terms.append("(" + " AND ".join(items) + ")")
    return " OR ".join(terms), params


def _in(column: str, values: Sequence[str]) -> list[tuple[str, list[object]]]:
    return [
        (f"{column} IN ({', '.join('?' for _ in chunk)})", list[object](chunk))
        for chunk in (values[i : i + CHUNK] for i in range(0, len(values), CHUNK))
    ]


class Mem0SideWriter:
    """Erase and probe for one `mem0_pgvector` store's side copies. Construction does no I/O."""

    def __init__(self, config: Mapping[str, object], write_credentials: Mapping[str, object]) -> None:
        self.config = config
        self._credentials = write_credentials
        self._conn: psycopg.Connection[Any] | None = None

    # ---- public --------------------------------------------------------------------------------

    def erase(
        self, memory_ids: Iterable[str], scopes: Iterable[Mapping[str, str]], purge_history: bool
    ) -> dict[str, SideResult]:
        """Erase the side copies of `memory_ids` (collection UUIDs) and of the subject `scopes` (dicts over
        user_id/agent_id/run_id; a row matches a dict when it carries all of its keys with those values;
        empty = by memory ids only)."""
        ids, subject = self._inputs(memory_ids, scopes)
        return {
            ENTITIES: self._guard(ENTITIES, lambda: self._entities(ids, subject, erase=True)),
            HISTORY: self._guard(
                HISTORY, lambda: self._file(HISTORY, ids, subject, erase=True, keep=not purge_history)
            ),
            MESSAGES: self._guard(MESSAGES, lambda: self._file(MESSAGES, ids, subject, erase=True)),
        }

    def probe(self, memory_ids: Iterable[str], scopes: Iterable[Mapping[str, str]]) -> dict[str, SideResult]:
        """Count what `erase` with the same inputs would select (read-only)."""
        ids, subject = self._inputs(memory_ids, scopes)
        return {
            ENTITIES: self._guard(ENTITIES, lambda: self._entities(ids, subject, erase=False)),
            HISTORY: self._guard(HISTORY, lambda: self._file(HISTORY, ids, subject, erase=False)),
            MESSAGES: self._guard(MESSAGES, lambda: self._file(MESSAGES, ids, subject, erase=False)),
        }

    def _inputs(
        self, memory_ids: Iterable[str], scopes: Iterable[Mapping[str, str]]
    ) -> tuple[list[str], list[dict[str, str]]]:
        """Validated inputs; configuration errors raise here, before any side copy is touched (they are
        the executor's to fix, not a per-copy outcome)."""
        ids, subject = _memory_ids(memory_ids), _scopes(scopes)
        conninfo = self._credentials.get("conninfo")
        if not isinstance(conninfo, str) or not conninfo:
            raise ValueError("write_credentials need a conninfo")
        self._history_path()
        return ids, subject

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()

    @staticmethod
    def _guard(side: str, run: Any) -> SideResult:
        try:
            result: SideResult = run()
            return result
        except ReadOnlyCredential:
            raise  # a configuration error: never a per-copy outcome
        except Exception as exc:  # noqa: BLE001 - per side copy; the class name goes on the receipt
            return SideResult(side, "error", error_class=type(exc).__name__)

    # ---- entity table (Postgres) ---------------------------------------------------------------

    def _connection(self) -> psycopg.Connection[Any]:
        if self._conn is None or self._conn.closed:
            self._conn = connect_writable(str(self._credentials["conninfo"]))
        return self._conn

    def _entities(self, ids: list[str], subject: list[dict[str, str]], erase: bool) -> SideResult:
        from psycopg import sql
        from psycopg.types.json import Jsonb

        if not ids and not subject:
            return SideResult(ENTITIES, "erased" if erase else "clean")
        collection = _storeref.collection_name(self.config, "pgvector")
        params = {"ids": ids, "scopes": [Jsonb(scope) for scope in subject]}
        conn = self._connection()
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                # The entity table lives in the collection table's schema (Mem0 copies the config).
                # The collection must be found first: a wrong name or a missing grant is an error, so
                # "absent" (verified) only ever means the collection is there and Mem0 made no entities.
                cur.execute(
                    "SELECT e.oid IS NOT NULL, n.nspname, "
                    "ARRAY(SELECT attname || ' ' || format_type(atttypid, NULL) FROM pg_attribute "
                    "WHERE attrelid = e.oid AND attnum > 0 AND NOT attisdropped) "
                    "FROM pg_class m JOIN pg_namespace n ON n.oid = m.relnamespace "
                    "LEFT JOIN pg_class e ON e.relnamespace = m.relnamespace AND e.relname = %s "
                    "WHERE m.oid = to_regclass(quote_ident(%s))",
                    [collection + side_mod.ENTITY_SUFFIX, collection],
                )
                info = cur.fetchone()
                if info is None:
                    raise side_mod.SideStoreMissing()
                if not info[0]:
                    return SideResult(ENTITIES, "absent")
                if not {"id uuid", "payload jsonb"} <= set(info[2] or ()):
                    raise side_mod.SideSchemaUnknown()
                table = sql.Identifier(info[1], collection + side_mod.ENTITY_SUFFIX)
                if not erase:
                    cur.execute(sql.SQL(_ENTITY_COUNT).format(table=table), params)
                    left = int(cur.fetchone()[0])  # type: ignore[index]
                    return SideResult(ENTITIES, "remaining" if left else "clean", left)
                cur.execute(sql.SQL(_ENTITY_DELETE).format(table=table), params)
                changed = max(cur.rowcount, 0)
                cur.execute(sql.SQL(_ENTITY_UPDATE).format(table=table), params)
                changed += max(cur.rowcount, 0)
                return SideResult(ENTITIES, "erased", changed)
        except Exception:
            self.close()  # a broken connection is replaced on the next call
            raise

    # ---- history file (SQLite) -----------------------------------------------------------------

    def _history_path(self) -> str | None:
        path = self.config.get("history_db_path")
        if path is None:
            return None
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("history_db_path must be an absolute path")
        return path

    def _file(
        self, side: str, ids: list[str], subject: list[dict[str, str]], erase: bool, keep: bool = False
    ) -> SideResult:
        """history: rows of an erased memory, and rows whose actor_id (Mem0's attributed_to, a person) is
        a subject user_id, so the subject's identifier does not survive in other memories' history; `keep`
        (no purge_history) only counts them. messages: rows of a subject scope; with no subject scope
        nothing can be selected, so they are reported kept, never clean."""
        path = self._history_path()
        if path is None:
            return SideResult(side, "unconfigured")
        if side == MESSAGES and not subject:
            return SideResult(side, "kept")
        if not Path(path).is_file():
            # Mem0 makes the file (and both tables) when it starts: a missing file is a missing mount,
            # not an empty store, so it is never reported as verified.
            raise side_mod.SideStoreMissing()
        erase = erase and not keep
        conn = sqlite3.connect(
            Path(path).as_uri() + ("?mode=rw" if erase else "?mode=ro"), uri=True, timeout=HISTORY_TIMEOUT_S
        )
        try:
            if not side_mod.HistoryFile(path).has(side):
                return SideResult(side, "absent")
            selections: list[tuple[str, list[object]]]
            if side == HISTORY:
                actors = sorted({scope["user_id"] for scope in subject if "user_id" in scope})
                if actors and "actor_id" not in {r[1] for r in conn.execute("PRAGMA table_info(history)")}:
                    raise side_mod.SideSchemaUnknown()
                selections = _in("memory_id", ids) + _in("actor_id", actors)
            else:
                step = CHUNK // 3
                selections = [_scope_match(subject[i : i + step]) for i in range(0, len(subject), step)]
            if erase:
                removed = 0
                with conn:  # one transaction: all of this side copy's rows or none
                    for where, params in selections:
                        removed += conn.execute(f"DELETE FROM {side} WHERE {where}", params).rowcount
                return SideResult(side, "erased", removed)
            left: set[object] = set()  # row ids: a row selected twice (memory and actor) counts once
            for where, params in selections:
                left.update(r[0] for r in conn.execute(f"SELECT id FROM {side} WHERE {where}", params))
            if keep:
                return SideResult(side, "kept", len(left))
            return SideResult(side, "remaining" if left else "clean", len(left))
        finally:
            conn.close()


__all__ = ["SIDES", "Mem0SideWriter", "ReadOnlyCredential", "SideResult", "Status", "connect_writable"]
