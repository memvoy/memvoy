"""Mem0's side copies outside the collection table (Mem0 Gaps G2; schema memvoy#108; pinned to Mem0 2.2.1).

Mem0 2.2.1 keeps memory content in three more places:
- `<collection>_entities`, a vector table like the collection (`id uuid, vector, payload jsonb`); payload
  `data` (entity text), `entity_type`, `linked_memory_ids` (collection memory ids) and the scope keys. It
  has no timestamp. Read by `mem0_pgvector`.
- the history file's `history` table: one row per add/update/delete of a memory (`memory_id`,
  `old_memory`, `new_memory`, times). One file per process by default, so it can hold several
  collections' rows.
- the history file's `messages` table: the last 10 conversation messages per session scope
  (`session_scope` = "agent_id=..&run_id=..&user_id=..", sorted keys, `%`, `&`, `=` escaped). No memory link.

Each is its own store on the wire (`store.side_of` = the collection's ref). Side native ids carry a
prefix (`entity:`, `history:`, `message:`), so one known-id map holds the collection and its side copies
and the collection's absence check never sees a side id. Only ids and keyed hashes leave the process.

This module reads the history file (SQLite, opened read-only, one short connection per page so no read
lock is held between pages) and holds the shared helpers.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ENTITIES, HISTORY, MESSAGES = "entities", "history", "messages"
SIDES = (ENTITIES, HISTORY, MESSAGES)
SIDE_KIND = {ENTITIES: "mem0_entities", HISTORY: "mem0_history", MESSAGES: "mem0_messages"}
PREFIX = {ENTITIES: "entity:", HISTORY: "history:", MESSAGES: "message:"}
ENTITY_SUFFIX = "_entities"  # Mem0 2.2.1 _entity_collection_name, every provider but s3_vectors
SCOPE_KEYS = ("user_id", "agent_id", "run_id")
HISTORY_TIMEOUT_S = 5

# Columns read per table, and the ones Mem0 2.2.1 has that must be there (schema check).
_KEY_COLUMN = {HISTORY: "memory_id", MESSAGES: "session_scope"}
_ROW_COLUMNS = {
    HISTORY: "id, memory_id, new_memory, old_memory, updated_at, created_at",
    MESSAGES: "id, session_scope, content, created_at",
}
_REQUIRED = {
    HISTORY: frozenset({"id", "memory_id", "old_memory", "new_memory", "created_at", "updated_at"}),
    MESSAGES: frozenset({"id", "session_scope", "content", "created_at"}),
}

Row = Sequence[Any]


class SideSchemaUnknown(Exception):
    """A side copy exists but does not have the pinned Mem0 columns: reported, never read."""


class SideStoreMissing(Exception):
    """A side copy that ids were seen in before can no longer be found or read: reported, and no id of
    it is reported absent (a lost grant or mount must not look like a mass delete)."""


def side_of(value: str) -> str | None:
    """The side a known native value belongs to (by its prefix); None for a collection id."""
    for side, prefix in PREFIX.items():
        if value.startswith(prefix):
            return side
    return None


def strip(side: str, value: str) -> str | None:
    """The store's own id of a prefixed native value; None if it is not one of `side`."""
    prefix = PREFIX[side]
    return value[len(prefix) :] if value.startswith(prefix) and len(value) > len(prefix) else None


def unescape(text: str) -> str:
    """The inverse of Mem0's session-scope value escaping (`%`, `&`, `=`), which `mem0_probe` re-applies
    to select a scope: the probe, the export and verify's subject values depend on it exactly."""
    return text.replace("%3D", "=").replace("%26", "&").replace("%25", "%")


def parse_session_scope(text: object) -> dict[str, str] | None:
    """Mem0's session scope string back into {user_id, agent_id, run_id} (the keys present); None for a
    string Mem0 2.2.1 would not write."""
    if not isinstance(text, str) or not text:
        return None
    out: dict[str, str] = {}
    for item in text.split("&"):
        key, sep, value = item.partition("=")
        if not sep or key not in SCOPE_KEYS or key in out or not value:
            return None
        out[key] = unescape(value)
    return out


def scope_key(scope: Mapping[str, object]) -> tuple[object, ...]:
    """A scope as a comparable tuple (absent keys None), as `discover` groups the collection."""
    return tuple(scope.get(k) or None for k in SCOPE_KEYS)


class HistoryFile:
    """Mem0's history SQLite file, read-only. Every call opens, reads and closes."""

    def __init__(self, path: str) -> None:
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        if not Path(self.path).is_file():
            raise SideStoreMissing()
        try:
            return sqlite3.connect(Path(self.path).as_uri() + "?mode=ro", uri=True, timeout=HISTORY_TIMEOUT_S)
        except sqlite3.Error:
            raise SideStoreMissing() from None

    def _read(self, query: str, params: Sequence[object] = ()) -> list[Row]:
        conn = self._connect()
        try:
            return list(conn.execute(query, params).fetchall())
        finally:
            conn.close()

    def has(self, side: str) -> bool:
        """Whether the table is there with the pinned columns: False when it is absent, SideSchemaUnknown
        when it is there without them."""
        columns = {r[1] for r in self._read(f"PRAGMA table_info({side})")}
        if not columns:
            return False
        if not _REQUIRED[side] <= columns:
            raise SideSchemaUnknown()
        return True

    def page(self, side: str, after: str, limit: int) -> list[Row]:
        """(id, memory_id or session_scope) of the next `limit` rows by id after `after`."""
        return self._read(
            f"SELECT id, {_KEY_COLUMN[side]} FROM {side} WHERE id > ? ORDER BY id LIMIT ?", (after, limit)
        )

    def rows(self, side: str, ids: Sequence[str]) -> list[Row]:
        if not ids:
            return []
        marks = ", ".join("?" for _ in ids)
        return self._read(f"SELECT {_ROW_COLUMNS[side]} FROM {side} WHERE id IN ({marks}) ORDER BY id", ids)
