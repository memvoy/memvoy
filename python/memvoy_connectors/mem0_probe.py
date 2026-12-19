"""Read-only probes of a Mem0 store's side copies (plan and prove S2; Mem0 gaps G3; pinned to Mem0 2.2.1).

Memvoy never writes to a customer's memory store (DECISIONS 2026-12-18, ask 5dde7e4f). A deletion or
rollback plan is applied by the customer (the export scripts in `memvoy_export`), and Memvoy proves it
by reading. These probes count, per side copy, what is left of some memories and subject scopes:
- entities (`<collection>_entities`): rows linking one of the memory ids, and rows in a subject scope
  (entity names about the subject);
- history (history file `history`): rows of one of the memory ids (Mem0's own delete keeps them and adds
  a DELETE row holding the last text), and rows whose `actor_id` is a subject `user_id` (Mem0's
  attributed_to names a person; an agent id is not matched);
- messages (history file `messages`): rows whose session scope is in a subject scope. Messages have no
  memory link, so without a subject scope they are `not_checkable`.
A row is in a subject scope (a dict over user_id/agent_id/run_id) when it carries all of the dict's keys
with those values.

The selections (`entity_where`, `history_selections`, `messages_selections`) are shared with the export
templates, so what a probe counts is exactly what the customer's script removes. Only WHERE clauses and
SELECTs live here; the Postgres session is the connector's read-only one and the history file is opened
read-only. Results carry counts and an error class only, never ids or text.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from . import mem0_side as side_mod
from .mem0_side import ENTITIES, HISTORY, HISTORY_TIMEOUT_S, MESSAGES, SCOPE_KEYS, SIDES

if TYPE_CHECKING:
    import psycopg

Status = Literal["clean", "remaining", "absent", "unconfigured", "not_checkable", "error"]
VERIFIED = frozenset({"clean", "absent"})  # the only statuses a receipt may call verified

CHUNK = 500  # ids per SQLite statement (under SQLITE_MAX_VARIABLE_NUMBER everywhere)

# Entity rows: linked_memory_ids as a JSON array (anything else counts as empty), compared lower-case
# (Mem0 writes str(uuid); the connector reads upper-case ids too). Named psycopg parameters: %(ids)s is a
# text[] of memory ids, %(scopes)s a jsonb[] of subject scopes.
LINKED = (
    "(CASE WHEN jsonb_typeof(payload->'linked_memory_ids') = 'array' "
    "THEN payload->'linked_memory_ids' ELSE '[]'::jsonb END)"
)
LINKS_SELECTED = (
    f"EXISTS (SELECT 1 FROM jsonb_array_elements_text({LINKED}) l WHERE lower(l) = ANY(%(ids)s::text[]))"
)
IN_SUBJECT = "payload @> ANY(%(scopes)s::jsonb[])"  # carries every key of one scope, with its value
ENTITY_WHERE = f"{IN_SUBJECT} OR {LINKS_SELECTED}"


@dataclass(frozen=True)
class SideProbe:
    """One side copy's count. clean: nothing left; remaining: rows left; absent: the table is not there
    (Mem0 makes the entity table on first use); unconfigured: no history file configured; not_checkable:
    the store cannot select these rows (messages without a subject scope, a hosted API without a route);
    error: error_class says why. Only clean and absent are verified."""

    side: str
    status: Status
    rows: int = 0
    error_class: str | None = None


def memory_ids(values: Iterable[str]) -> list[str]:
    """Collection memory ids, lower-case canonical UUIDs (side prefixes stripped first)."""
    out: set[str] = set()
    for value in values:
        try:
            out.add(str(uuid.UUID(value)))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("memory_ids must be UUIDs (strip side prefixes first)") from None
    return sorted(out)


def subject_scopes(values: Iterable[Mapping[str, str]]) -> list[dict[str, str]]:
    """Subject scopes: each a non-empty dict over user_id/agent_id/run_id with non-empty string values
    (an empty dict would match every row)."""
    out: list[dict[str, str]] = []
    for value in values:
        if not isinstance(value, Mapping) or not value:
            raise ValueError("scopes must be non-empty dicts over user_id, agent_id, run_id")
        scope = dict(value)
        if not set(scope) <= set(SCOPE_KEYS) or not all(isinstance(v, str) and v for v in scope.values()):
            raise ValueError("scopes must be non-empty dicts over user_id, agent_id, run_id")
        if scope not in out:
            out.append(scope)
    return out


def _in(column: str, values: Sequence[str]) -> list[tuple[str, list[object]]]:
    return [
        (f"{column} IN ({', '.join('?' for _ in chunk)})", list[object](chunk))
        for chunk in (values[i : i + CHUNK] for i in range(0, len(values), CHUNK))
    ]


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


def history_selections(
    ids: Sequence[str], subject: Sequence[Mapping[str, str]]
) -> list[tuple[str, list[object]]]:
    """(WHERE, params) chunks of the `history` rows of `ids` and of the subjects' user_ids as actor."""
    actors = sorted({scope["user_id"] for scope in subject if "user_id" in scope})
    return _in("memory_id", ids) + _in("actor_id", actors)


def messages_selections(subject: Sequence[Mapping[str, str]]) -> list[tuple[str, list[object]]]:
    """(WHERE, params) chunks of the `messages` rows in the subject scopes (none without a scope)."""
    step = CHUNK // 3
    return [_scope_match(subject[i : i + step]) for i in range(0, len(subject), step)]


def entity_table(cur: Any, collection: str) -> psycopg.sql.Identifier | None:
    """The entity table, in the collection table's schema (Mem0 copies the config); None when Mem0 has
    made none. The collection must be found first: a wrong name or a missing grant raises
    SideStoreMissing, so "absent" (verified) only means the collection is there and has no entities."""
    from psycopg import sql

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
        return None
    if not {"id uuid", "payload jsonb"} <= set(info[2] or ()):
        raise side_mod.SideSchemaUnknown()
    return sql.Identifier(info[1], collection + side_mod.ENTITY_SUFFIX)


def probe_entities(cur: Any, collection: str, ids: list[str], subject: list[dict[str, str]]) -> SideProbe:
    """Count the entity rows `ids` and `subject` select, on a read-only cursor."""
    from psycopg import sql
    from psycopg.types.json import Jsonb

    if not ids and not subject:
        return SideProbe(ENTITIES, "clean")
    table = entity_table(cur, collection)
    if table is None:
        return SideProbe(ENTITIES, "absent")
    cur.execute(
        sql.SQL("SELECT count(*) FROM {table} WHERE " + ENTITY_WHERE).format(table=table),
        {"ids": ids, "scopes": [Jsonb(scope) for scope in subject]},
    )
    left = int(cur.fetchone()[0])
    return SideProbe(ENTITIES, "remaining" if left else "clean", left)


def probe_file(path: str | None, side: str, ids: list[str], subject: list[dict[str, str]]) -> SideProbe:
    """Count the `history` or `messages` rows `ids` and `subject` select, with the file opened read-only."""
    if path is None:
        return SideProbe(side, "unconfigured")
    if side == MESSAGES and not subject:
        return SideProbe(side, "not_checkable")
    if not Path(path).is_file():
        # Mem0 makes the file (and both tables) when it starts: a missing file is a missing mount, not an
        # empty store, so it is never reported as verified.
        raise side_mod.SideStoreMissing()
    if not side_mod.HistoryFile(path).has(side):
        return SideProbe(side, "absent")
    conn = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=HISTORY_TIMEOUT_S)
    try:
        if side == HISTORY:
            if any("user_id" in s for s in subject) and "actor_id" not in {
                r[1] for r in conn.execute("PRAGMA table_info(history)")
            }:
                raise side_mod.SideSchemaUnknown()
            selections = history_selections(ids, subject)
        else:
            selections = messages_selections(subject)
        left: set[object] = set()  # row ids: a row selected twice (memory and actor) counts once
        for where, params in selections:
            left.update(r[0] for r in conn.execute(f"SELECT id FROM {side} WHERE {where}", params))
    finally:
        conn.close()
    return SideProbe(side, "remaining" if left else "clean", len(left))


# ---- subject values (plan and prove PP4b: verify by hashed subject scope) ------------------------------
#
# Verify holds only an erasure's keyed hashes, never the subjects. The data plane (which holds the hash
# key) lists the distinct scope values a side copy holds, keeps those whose hash is one of the plan's, and
# probes with them as above. So what verify counts stays exactly what the export removes. A value is
# taken as the selection compares it: entities `payload->>key` (what `payload @>` tests), history
# `actor_id` (user_id only, as `history_selections`), messages each `key=value` item of the session scope,
# unescaped (what `_scope_match` re-escapes).

ValuesStatus = Literal["ok", "absent", "unconfigured", "not_checkable", "scan_incomplete", "error"]
MAX_ROWS = 1_000_000  # rows of one side copy scanned for its values, at most
MAX_VALUES = 100_000  # distinct values of one side copy, at most
SIDE_KEYS: Mapping[str, tuple[str, ...]] = {  # the scope keys each side's selection reads
    ENTITIES: SCOPE_KEYS,
    HISTORY: ("user_id",),
    MESSAGES: SCOPE_KEYS,
}


@dataclass(frozen=True)
class SideValues:
    """The distinct subject-scope values one side copy holds, per key. ok: the whole side copy was read,
    so a value not listed is in no row; absent / unconfigured / not_checkable as for SideProbe;
    scan_incomplete: past MAX_ROWS or MAX_VALUES (never an absence); error: the class only. `values` are
    plaintext: never log or return them. `rows` is the side copy's row count (no value)."""

    side: str
    status: ValuesStatus
    values: Mapping[str, frozenset[str]] = field(default_factory=dict, repr=False)
    rows: int = 0
    error_class: str | None = None


def _values(side: str, pairs: Iterable[tuple[object, object]], rows: int, max_values: int) -> SideValues:
    out: dict[str, set[str]] = {}
    n = 0
    for key, value in pairs:
        if not isinstance(key, str) or key not in SIDE_KEYS[side] or not isinstance(value, str) or not value:
            continue
        bucket = out.setdefault(key, set())
        if value not in bucket:
            bucket.add(value)
            n += 1
            if n > max_values:
                return SideValues(side, "scan_incomplete", rows=rows)
    return SideValues(side, "ok", {k: frozenset(v) for k, v in out.items()}, rows=rows)


def entity_values(
    cur: Any, collection: str, max_rows: int = MAX_ROWS, max_values: int = MAX_VALUES
) -> SideValues:
    """The entity rows' distinct user_id/agent_id/run_id values, on a read-only cursor."""
    from psycopg import sql

    table = entity_table(cur, collection)
    if table is None:
        return SideValues(ENTITIES, "absent")
    cur.execute(sql.SQL("SELECT count(*) FROM {table}").format(table=table))
    rows = int(cur.fetchone()[0])
    if rows > max_rows:
        return SideValues(ENTITIES, "scan_incomplete", rows=rows)
    # Only JSON strings: `payload @>` compares the scope's string values, so a number (123) is never
    # selected by the probe or removed by the export, and listing it as "123" would resolve a subject
    # that then probes clean while the row stays.
    lateral = ", ".join(f"('{k}', payload->'{k}')" for k in SCOPE_KEYS)
    cur.execute(
        sql.SQL(
            "SELECT DISTINCT x.k, x.j #>> '{{}}' FROM {table}, LATERAL (VALUES " + lateral + ") AS x(k, j) "
            "WHERE jsonb_typeof(x.j) = 'string' AND x.j #>> '{{}}' <> '' LIMIT %(limit)s"
        ).format(table=table),
        {"limit": max_values + 1},
    )
    fetched = cur.fetchall()
    if len(fetched) > max_values:  # cut short by the LIMIT: values past it were never read
        return SideValues(ENTITIES, "scan_incomplete", rows=rows)
    return _values(ENTITIES, fetched, rows, max_values)


def _scope_items(text: object) -> Iterator[tuple[str, str]]:
    """A session scope's key=value items, unescaped. Lenient (unlike parse_session_scope): every item
    `_scope_match` could find in it, so a scope Mem0 would not write is never skipped."""
    if not isinstance(text, str):
        return
    for item in text.split("&"):
        key, sep, value = item.partition("=")
        if sep and value:
            yield key, side_mod.unescape(value)


def file_values(
    path: str | None, side: str, max_rows: int = MAX_ROWS, max_values: int = MAX_VALUES
) -> SideValues:
    """The `history` (actor_id, as user_id) or `messages` (session scope items) distinct values, with
    the file opened read-only."""
    if side not in (HISTORY, MESSAGES):
        raise ValueError("file_values reads history or messages")
    if path is None:
        return SideValues(side, "unconfigured")
    if not Path(path).is_file():
        raise side_mod.SideStoreMissing()  # as for probe_file: a missing mount is never an absence
    if not side_mod.HistoryFile(path).has(side):
        return SideValues(side, "absent")
    conn = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=HISTORY_TIMEOUT_S)
    try:
        rows = int(conn.execute(f"SELECT count(*) FROM {side}").fetchone()[0])
        if rows > max_rows:
            return SideValues(side, "scan_incomplete", rows=rows)
        if side == HISTORY:
            if "actor_id" not in {r[1] for r in conn.execute("PRAGMA table_info(history)")}:
                raise side_mod.SideSchemaUnknown()
            actors = conn.execute(
                "SELECT DISTINCT actor_id FROM history WHERE actor_id IS NOT NULL LIMIT ?", [max_values + 1]
            ).fetchall()
            if len(actors) > max_values:  # cut short by the LIMIT, before any value is filtered out
                return SideValues(side, "scan_incomplete", rows=rows)
            return _values(side, (("user_id", r[0]) for r in actors), rows, max_values)
        # Distinct scopes first (bounded), then their items.
        scopes = conn.execute(
            "SELECT DISTINCT session_scope FROM messages WHERE session_scope IS NOT NULL LIMIT ?",
            [max_values + 1],
        ).fetchall()
        if len(scopes) > max_values:
            return SideValues(side, "scan_incomplete", rows=rows)
        return _values(side, (kv for (text,) in scopes for kv in _scope_items(text)), rows, max_values)
    finally:
        conn.close()


def guard_values(side: str, run: Any) -> SideValues:
    """One side copy's values; a failure is that copy's error class, never a message."""
    try:
        result: SideValues = run()
        return result
    except Exception as exc:  # noqa: BLE001 - per side copy
        return SideValues(side, "error", error_class=type(exc).__name__)


def guard(side: str, run: Any) -> SideProbe:
    """One side copy's probe; a failure is that copy's error class, never a message."""
    try:
        result: SideProbe = run()
        return result
    except Exception as exc:  # noqa: BLE001 - per side copy; the class name goes on the receipt
        return SideProbe(side, "error", error_class=type(exc).__name__)


def side_names(sides: Iterable[str] | None) -> list[str]:
    """The side copies asked for, in SIDES order (None: all). An unknown name raises."""
    if sides is None:
        return list(SIDES)
    wanted = set(sides)
    if not wanted <= set(SIDES):
        raise ValueError("sides must be among entities, history, messages")
    return [side for side in SIDES if side in wanted]


def not_checkable(sides: Iterable[str] = SIDES) -> dict[str, SideProbe]:
    return {side: SideProbe(side, "not_checkable") for side in sides}


__all__ = [
    "ENTITY_WHERE",
    "MAX_ROWS",
    "MAX_VALUES",
    "SIDE_KEYS",
    "SideValues",
    "entity_values",
    "file_values",
    "guard_values",
    "side_names",
    "VERIFIED",
    "SideProbe",
    "Status",
    "history_selections",
    "memory_ids",
    "messages_selections",
    "not_checkable",
    "probe_entities",
    "probe_file",
    "subject_scopes",
]
