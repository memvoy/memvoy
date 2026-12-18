"""Restore, erase and re-check memories in a `mem0_pgvector` main store (executor groundwork W1; design
10.1 `ConnectorWriter`, 14.5 preconditions, 14.8 F5 and F16).

memvoy-executor calls it for each step of a signed command, after its own checks.

`current(native_id)` reads the memory with the executor's credentials; `current_hash` is its keyed
content hash, or "absent". The executor compares it with the step's `expect` (design 14.5).

`restore(native_id, ref, expected_current_hash, expected_after_hash)` writes the text of Mem0's history
row `ref` (the `native_version_ref` the connector reported, as `get_version` reads it) back to the
memory, as Mem0 2.2.1's `Memory.update` would:
- payload: Mem0's fields (`data`, its md5 `hash`, `text_lemmatized`, `updated_at` now, `created_at`
  kept); every other key, the owner keys included, is kept;
- vector: the text embedded with Mem0's own embedder class (`config["embedder"]`, the agent's Mem0
  embedder; Mem0's default, OpenAI, when absent; the key from the environment as Mem0 reads it, or
  `write_credentials["embedder_api_key"]`);
- entities (`<collection>_entities`, when Mem0 has made it): the memory's id is dropped from the
  entities of its scope (Mem0's drop-link rule), then the restored text's entities are linked (Mem0's
  extraction, exact match by normalized text, else a semantic match at score 0.95, else a new entity);
- history: Mem0's UPDATE row (old text -> restored text).
The precondition is checked again inside the transaction that writes, with the row locked, so a write
by the agent between the executor's check and this write is never overwritten (C13). The collection
row, its vector and the entities commit together; the history row (another file) follows, as in Mem0.
A crash between the two leaves the memory restored without its history row; the next attempt finds
the memory already restored.

A deleted memory (expected "absent") comes back only with the step's `restore_as` and `scope` (W1b,
DECISIONS 2026-12-18): Mem0's history does not keep a memory's owner, so the signed step carries the
owner keys from Memvoy's records (native {v, h} pairs; each h must be the keyed hash of its v, and the
v is written exactly as signed), and the planner's new id, which the executor's `write.expect` links
to the old one (`supersedes`). It is written as Mem0 2.2.1's `_create_memory` would: a new row under
`restore_as`, its entities linked in `scope`, and Mem0's ADD history row. The old id must still be
absent and the new one absent or already holding the text. Without them, the step is refused as
`absent` and nothing is written.

`restore_many` is the bulk path (e.g. undoing a mass-loss episode): per chunk of steps, one batch
embedding call and one batch entity extraction, then each step in its own transaction.

`erase(native_ids, purge_history, scopes)` deletes the memories' rows in one transaction, then erases
their side copies (`memvoy_writers.mem0_side`) with the same ids and subject scopes. Mem0's own delete
would add a DELETE history row holding the last text, so it is not used. `probe` counts what is left.

Results carry statuses, counts and error class names only, never ids or text. A read-only credential
raises `ReadOnlyCredential` before any write. Construction does no I/O.
"""

from __future__ import annotations

import hashlib
import sqlite3
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol

from memvoy import _storeref
from memvoy._keys import Hasher
from memvoy_connectors import mem0_side as side_mod
from memvoy_connectors.contract import Record
from memvoy_connectors.mem0_pgvector import _COLUMNS, SCOPE_KEYS, Mem0PgvectorConnector

from .mem0_side import (
    HISTORY_TIMEOUT_S,
    STATEMENT_TIMEOUT_MS,
    Mem0SideWriter,
    SideResult,
    connect_writable,
)

if TYPE_CHECKING:
    import psycopg

ABSENT = "absent"  # the hash of a memory that is not there (design 14.2 `current_content_hash`)
ENTITY_MATCH = 0.95  # Mem0 2.2.1 _upsert_entity: a semantic match needs this score (1 - cosine distance)
ENTITY_LIST_MAX = 10_000  # Mem0 lists at most this many entities of a scope for the exact match
RESTORE_CHUNK = 100  # restore_many: steps embedded per batch call

Status = Literal[
    "restored",  # written
    "already",  # the memory already holds the restored text (a resumed step): nothing written
    "changed_since_plan",  # the memory holds neither the expected nor the restored text: nothing written
    "absent",  # the memory is not there: nothing written
    "version_missing",  # no such history row for this memory (or it is a delete): nothing written
    "version_mismatch",  # the history row's text is not the one the plan saw: nothing written
    "erased",
    "clean",
    "remaining",
    "error",
]


class Embedder(Protocol):
    def embed(self, text: str, memory_action: str | None = None) -> list[float]: ...


@dataclass(frozen=True)
class WriteResult:
    """A restore's outcome, or the main store's part of an erase or probe. rows: rows written, deleted or
    left. history: for a restore, whether Mem0's UPDATE history row was written ("written", "error"
    with history_error_class, or None when nothing was written)."""

    status: Status
    rows: int = 0
    error_class: str | None = None
    history: Literal["written", "error"] | None = None
    history_error_class: str | None = None


@dataclass(frozen=True)
class EraseResult:
    main: WriteResult
    sides: Mapping[str, SideResult] = field(default_factory=dict)


@dataclass(frozen=True)
class RestoreStep:
    """One restore step of a signed command (design 14.2). `scope` and `restore_as` restore a deleted
    memory (expected_current_hash "absent"): Mem0 keeps no owner for it, so the step carries the owner
    keys from Memvoy's records, and the planner picks its new id, so a retried step finds it (W1b)."""

    native_id: str
    ref: str
    expected_current_hash: str
    expected_after_hash: str | None = None
    scope: Mapping[str, Mapping[str, str]] | None = None  # as signed: {"user_id": {"v": ..., "h": ...}}
    restore_as: str | None = None


def _owner(scope: Mapping[str, Mapping[str, str]]) -> dict[str, str]:
    """The owner keys to write, exactly as signed (each pair's "v")."""
    return {k: pair["v"] for k, pair in scope.items()}


@dataclass(frozen=True)
class _Version:
    text: str
    after: str  # its keyed content hash
    actor_id: str | None
    role: str | None


class EmbeddingCountMismatch(RuntimeError):
    """The embedder or entity extractor returned a different number of results than texts."""


def _uuid(value: object) -> str:
    """Mem0's id form (lower-case canonical UUID)."""
    try:
        if isinstance(value, str):
            return str(uuid.UUID(value))
    except ValueError:
        pass
    raise ValueError("native ids must be UUIDs")


def normalize_entity(text: str) -> str:
    """Mem0 2.2.1 `Memory._normalize_entity_text`."""
    return " ".join(text.strip().lower().split())


def mem0_payload(existing: Mapping[str, Any], text: str, now: datetime | None = None) -> dict[str, Any]:
    """The payload Mem0 2.2.1's `Memory._update_memory` writes for new text (no metadata change)."""
    from mem0.utils.lemmatization import lemmatize_for_bm25  # type: ignore[import-untyped]

    payload = dict(existing)
    payload["data"] = text
    payload["hash"] = hashlib.md5(text.encode()).hexdigest()  # noqa: S324 - Mem0's own field
    payload["text_lemmatized"] = lemmatize_for_bm25(text)
    payload["created_at"] = existing.get("created_at")
    payload["updated_at"] = (now or datetime.now(timezone.utc)).isoformat()
    return payload


def new_payload(
    scope: Mapping[str, str],
    text: str,
    actor_id: str | None = None,
    role: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """The payload Mem0 2.2.1's `Memory._create_memory` writes for `text` added under `scope`."""
    from mem0.utils.lemmatization import lemmatize_for_bm25

    payload: dict[str, Any] = dict(scope)
    if actor_id is not None:
        payload["actor_id"] = actor_id
    if role is not None:
        payload["role"] = role
    payload["data"] = text
    payload["hash"] = hashlib.md5(text.encode()).hexdigest()  # noqa: S324 - Mem0's own field
    payload["created_at"] = (now or datetime.now(timezone.utc)).isoformat()
    payload["updated_at"] = payload["created_at"]
    payload["text_lemmatized"] = lemmatize_for_bm25(text)
    return payload


def _vector(values: Sequence[float]) -> str:
    return "[" + ",".join(repr(float(v)) for v in values) + "]"


class Mem0PgvectorWriter:
    """Writes to one `mem0_pgvector` store for memvoy-executor. `config` is the connector's config (the
    collection address, `history_db_path`) plus an optional `embedder` ({provider, config}, as in the
    agent's Mem0 config); `write_credentials["conninfo"]` is a libpq string for a role that may SELECT,
    UPDATE and DELETE the collection and its entity table, and INSERT into it; the history file must
    be writable."""

    kind = "mem0"
    backend = "pgvector"

    def __init__(
        self,
        config: Mapping[str, object],
        write_credentials: Mapping[str, object],
        hasher: Hasher,
        embedder: Embedder | None = None,
    ) -> None:
        self.config = config
        self._credentials = write_credentials
        self.hasher = hasher
        self._embedder = embedder
        self._conn: psycopg.Connection[Any] | None = None
        self._sides = Mem0SideWriter(config, write_credentials)

    # ---- reads ---------------------------------------------------------------------------------

    def current(self, native_id: str) -> Record | None:
        """The memory as the store holds it now, read with the write credentials (design 14.5).

        Database errors propagate raw, and their DETAIL can quote row values: callers log only
        `type(exc).__name__`."""
        row = self._one(f"SELECT {_COLUMNS} FROM {{table}} WHERE id = %s::uuid", [_uuid(native_id)])
        return Mem0PgvectorConnector._record(row) if row is not None else None

    def current_hash(self, native_id: str) -> str:
        record = self.current(native_id)
        return self.hasher.content(record.text) if record is not None else ABSENT

    # ---- restore -------------------------------------------------------------------------------

    def restore(
        self,
        native_id: str,
        ref: str,
        expected_current_hash: str,
        expected_after_hash: str | None = None,
        *,
        scope: Mapping[str, Mapping[str, str]] | None = None,
        restore_as: str | None = None,
    ) -> WriteResult:
        """Write history row `ref`'s text back to the memory when it holds `expected_current_hash`; with
        `restore_as` and `scope`, bring a deleted memory back under that new id (W1b)."""
        step = RestoreStep(native_id, ref, expected_current_hash, expected_after_hash, scope, restore_as)
        return next(iter(self.restore_many([step])))

    def restore_many(self, steps: Iterable[RestoreStep], chunk: int = RESTORE_CHUNK) -> Iterator[WriteResult]:
        """One result per step, in order, as each chunk of `chunk` steps is written (the bulk path, e.g.
        undoing a mass-loss episode): texts and entities are embedded with one `embed_batch` call per
        chunk, and entities extracted with Mem0's batch extractor. Each step is still its own
        transaction, so a run stopped halfway resumes: done steps report `already`. Every step is
        checked first; a malformed step raises before anything is written."""
        checked = [self._checked(s) for s in steps]
        if chunk < 1:
            raise ValueError("chunk must be at least 1")
        history = self._history_path()
        self._conninfo()
        return self._restore_chunks(checked, history, chunk)

    def _restore_chunks(self, steps: list[RestoreStep], history: str, chunk: int) -> Iterator[WriteResult]:
        for start in range(0, len(steps), chunk):
            yield from self._restore_chunk(steps[start : start + chunk], history)

    def _checked(self, step: RestoreStep) -> RestoreStep:
        if not isinstance(step.ref, str) or not step.ref:
            raise ValueError("ref must be a Mem0 history row id")
        expected = step.expected_current_hash
        if not isinstance(expected, str) or not expected:
            raise ValueError("expected_current_hash must be a content hash or 'absent'")
        memory_id = _uuid(step.native_id)
        if step.restore_as is None and step.scope is None:
            return replace(step, native_id=memory_id)
        if step.restore_as is None or step.scope is None:
            raise ValueError("restoring a deleted memory needs both restore_as and scope")
        if expected != ABSENT:
            raise ValueError("restore_as is only for a deleted memory (expected_current_hash 'absent')")
        new_id = _uuid(step.restore_as)
        if new_id == memory_id:
            raise ValueError("restore_as must be a new id")  # a self-supersedes would loop in Trace
        scope = step.scope
        if not isinstance(scope, Mapping) or not scope or not all(k in SCOPE_KEYS for k in scope):
            raise ValueError(f"scope must name some of {', '.join(SCOPE_KEYS)}")
        pairs: dict[str, dict[str, str]] = {}
        for key, pair in scope.items():
            value = pair.get("v") if isinstance(pair, Mapping) else None
            if not isinstance(value, str) or not 0 < len(value) <= 1024:
                raise ValueError("scope values must be native {v, h} pairs with a non-empty v")
            if pair.get("h") != self.hasher.native(value):
                raise ValueError("a scope pair's h is not the keyed hash of its v")
            pairs[key] = {"v": value, "h": pair["h"]}
        return replace(step, native_id=memory_id, restore_as=new_id, scope=pairs)

    def _restore_chunk(self, steps: list[RestoreStep], history: str) -> Iterator[WriteResult]:
        results: list[WriteResult | None] = [None] * len(steps)
        ready: list[tuple[int, _Version]] = []
        for i, step in enumerate(steps):
            try:
                got = self._prepare(step, history)
            except (ValueError, side_mod.SideStoreMissing):
                raise  # configuration errors (ReadOnlyCredential is one): the executor's to fix
            except Exception as exc:  # noqa: BLE001 - the class name goes on the receipt, never the message
                got = WriteResult("error", error_class=type(exc).__name__)
            if isinstance(got, WriteResult):
                results[i] = got
            else:
                ready.append((i, got))
        # Embeddings and entity extraction before any transaction: they call the embedding service.
        try:
            vectors = self._embed_many(
                [(v.text, "add" if steps[i].restore_as else "update") for i, v in ready]
            )
            entities = self._entities_many([v.text for _, v in ready])
        except (ValueError, side_mod.SideStoreMissing):
            raise
        except Exception as exc:  # noqa: BLE001
            for i, _ in ready:
                results[i] = WriteResult("error", error_class=type(exc).__name__)
            ready = []
        for n, (i, version) in enumerate(ready):
            results[i] = self._apply(steps[i], version, vectors[n], entities[n], history)
        for result in results:
            assert result is not None
            yield result

    def _prepare(self, step: RestoreStep, history: str) -> WriteResult | _Version:
        """The step's text, or the result when nothing needs writing (the 14.5 rule, checked again
        when writing)."""
        version = self._version(history, step.native_id, step.ref)
        if version is None:
            return WriteResult("version_missing")
        if step.expected_after_hash is not None and step.expected_after_hash != version.after:
            return WriteResult("version_mismatch")
        if step.restore_as is None:
            decided = self._decide(self.current(step.native_id), version.after, step.expected_current_hash)
        else:
            decided = self._decide_new(
                self.current(step.native_id), self.current(step.restore_as), version.after
            )
        return decided if decided is not None else version

    def _apply(
        self,
        step: RestoreStep,
        version: _Version,
        vector: list[float],
        entities: list[tuple[str, str, list[float]]],
        history: str,
    ) -> WriteResult:
        try:
            if step.restore_as is None:
                outcome = self._write(
                    step.native_id, version.text, version.after, step.expected_current_hash, vector, entities
                )
            else:
                assert step.scope is not None
                outcome = self._insert(step, version, vector, entities)
        except (ValueError, side_mod.SideStoreMissing):
            raise
        except Exception as exc:  # noqa: BLE001
            return WriteResult("error", error_class=type(exc).__name__)
        if isinstance(outcome, WriteResult):
            return outcome
        memory_id, prev, payload = outcome
        try:
            self._add_history(history, memory_id, prev, version.text, payload)
        except Exception as exc:  # noqa: BLE001
            return WriteResult("restored", 1, history="error", history_error_class=type(exc).__name__)
        return WriteResult("restored", 1, history="written")

    def _decide(self, record: Record | None, after: str, expected: str) -> WriteResult | None:
        """The 14.5 rule. None = write."""
        if record is None:
            return WriteResult("absent")
        current = self.hasher.content(record.text)
        if current == after:
            return WriteResult("already")
        if current != expected:
            return WriteResult("changed_since_plan")
        return None

    def _write(
        self,
        memory_id: str,
        text: str,
        after: str,
        expected: str,
        vector: list[float],
        entities: list[tuple[str, str, list[float]]],
    ) -> WriteResult | tuple[str, str | None, dict[str, Any]]:
        from psycopg import sql
        from psycopg.types.json import Jsonb

        conn = self._connection()
        table = self._table()
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                cur.execute(
                    sql.SQL("SELECT payload FROM {} WHERE id = %s::uuid FOR UPDATE").format(table),
                    [memory_id],
                )
                row = cur.fetchone()
                existing = row[0] if row is not None and isinstance(row[0], dict) else {}
                prev = existing.get("data")
                decided = self._decide(
                    Record(memory_id, prev) if isinstance(prev, str) else None, after, expected
                )
                if decided is not None or not isinstance(prev, str):
                    return decided or WriteResult("absent")
                payload = mem0_payload(existing, text)
                cur.execute(
                    sql.SQL("UPDATE {} SET vector = %s::vector, payload = %s WHERE id = %s::uuid").format(
                        table
                    ),
                    [_vector(vector), Jsonb(payload), memory_id],
                )
                scope = {k: payload[k] for k in SCOPE_KEYS if isinstance(payload.get(k), str) and payload[k]}
                entity_table = self._entity_table(cur)
                if entity_table is not None:
                    self._unlink(cur, entity_table, memory_id, scope)
                    self._link(cur, entity_table, memory_id, scope, entities)
                return memory_id, prev, payload
        except Exception:
            self.close()  # a broken connection is replaced on the next call
            raise

    def _decide_new(self, old: Record | None, new: Record | None, after: str) -> WriteResult | None:
        """The 14.5 rule for a deleted memory restored under a new id. None = write."""
        if new is not None:
            return WriteResult("already" if self.hasher.content(new.text) == after else "changed_since_plan")
        if old is not None:
            return WriteResult("changed_since_plan")  # it is back: the plan saw it deleted
        return None

    def _insert(
        self,
        step: RestoreStep,
        version: _Version,
        vector: list[float],
        entities: list[tuple[str, str, list[float]]],
    ) -> WriteResult | tuple[str, str | None, dict[str, Any]]:
        """Mem0 2.2.1 `_create_memory` under `restore_as`, with the step's owner scope."""
        from psycopg import sql
        from psycopg.types.json import Jsonb

        assert step.restore_as is not None and step.scope is not None
        old_id, new_id = step.native_id, step.restore_as
        conn = self._connection()
        table = self._table()

        def decide(cur: Any) -> WriteResult | None:
            cur.execute(
                sql.SQL("SELECT id::text, payload FROM {} WHERE id = ANY(%s::uuid[]) FOR UPDATE").format(
                    table
                ),
                [[old_id, new_id]],
            )
            rows = {str(i): p.get("data") if isinstance(p, dict) else None for i, p in cur.fetchall()}

            def rec(memory_id: str) -> Record | None:
                if memory_id not in rows:
                    return None
                text = rows[memory_id]
                return Record(memory_id, text if isinstance(text, str) else "")

            return self._decide_new(rec(old_id), rec(new_id), version.after)

        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                decided = decide(cur)
                if decided is not None:
                    return decided
                payload = new_payload(_owner(step.scope), version.text, version.actor_id, version.role)
                cur.execute(
                    sql.SQL(
                        "INSERT INTO {} (id, vector, payload) VALUES (%s::uuid, %s::vector, %s) "
                        "ON CONFLICT (id) DO NOTHING"
                    ).format(table),
                    [new_id, _vector(vector), Jsonb(payload)],
                )
                if cur.rowcount != 1:  # the same step, run at the same time, committed first
                    return decide(cur) or WriteResult("changed_since_plan")
                entity_table = self._entity_table(cur)
                if entity_table is not None:
                    self._link(cur, entity_table, new_id, _owner(step.scope), entities)
                return new_id, None, payload
        except Exception:
            self.close()
            raise

    # ---- entities (Mem0 2.2.1 _remove_memory_from_entity_store, _link_entities_for_memory) ------

    def _entities_many(self, texts: list[str]) -> list[list[tuple[str, str, list[float]]]]:
        """Per text, (type, text, embedding) of each entity Mem0 extracts, first per normalized text.
        One batch extraction and one batch embedding for all texts."""
        from mem0.utils.entity_extraction import extract_entities_batch  # type: ignore[import-untyped]

        if not texts:
            return []
        extracted = extract_entities_batch(texts) or []
        if len(extracted) != len(texts):
            raise EmbeddingCountMismatch()
        per_text: list[list[tuple[str, str]]] = []
        unique: dict[str, int] = {}
        for found in extracted:
            seen: set[str] = set()
            kept: list[tuple[str, str]] = []
            for entity_type, entity_text in found or []:
                key = normalize_entity(entity_text)
                if key and key not in seen:
                    seen.add(key)
                    kept.append((entity_type, entity_text))
                    unique.setdefault(entity_text, len(unique))
            per_text.append(kept)
        vectors = self._embed_many([(t, "add") for t in unique])
        return [[(et, tx, vectors[unique[tx]]) for et, tx in kept] for kept in per_text]

    def _entity_table(self, cur: psycopg.Cursor[Any]) -> psycopg.sql.Identifier | None:
        """The entity table, in the collection's schema; None when Mem0 has not made it yet."""
        from psycopg import sql

        collection = _storeref.collection_name(self.config, "pgvector")
        cur.execute(
            "SELECT n.nspname FROM pg_class m JOIN pg_namespace n ON n.oid = m.relnamespace "
            "JOIN pg_class e ON e.relnamespace = m.relnamespace AND e.relname = %s "
            "WHERE m.oid = to_regclass(quote_ident(%s))",
            [collection + side_mod.ENTITY_SUFFIX, collection],
        )
        row = cur.fetchone()
        return sql.Identifier(row[0], collection + side_mod.ENTITY_SUFFIX) if row is not None else None

    @staticmethod
    def _unlink(cur: Any, table: Any, memory_id: str, scope: Mapping[str, str]) -> None:
        from psycopg import sql
        from psycopg.types.json import Jsonb

        cur.execute(
            sql.SQL(
                "SELECT id, payload FROM {} WHERE payload @> %s "
                "AND jsonb_typeof(payload->'linked_memory_ids') = 'array' "
                "AND payload->'linked_memory_ids' ? %s FOR UPDATE"
            ).format(table),
            [Jsonb(dict(scope)), memory_id],
        )
        for entity_id, payload in cur.fetchall():
            rest = [m for m in payload["linked_memory_ids"] if m != memory_id]
            if rest:
                cur.execute(
                    sql.SQL("UPDATE {} SET payload = %s WHERE id = %s").format(table),
                    [Jsonb({**payload, "linked_memory_ids": rest}), entity_id],
                )
            else:
                cur.execute(sql.SQL("DELETE FROM {} WHERE id = %s").format(table), [entity_id])

    @staticmethod
    def _link(
        cur: Any,
        table: Any,
        memory_id: str,
        scope: Mapping[str, str],
        entities: list[tuple[str, str, list[float]]],
    ) -> None:
        from psycopg import sql
        from psycopg.types.json import Jsonb

        if not entities:
            return
        cur.execute(
            sql.SQL("SELECT id, payload FROM {} WHERE payload @> %s LIMIT %s").format(table),
            [Jsonb(dict(scope)), ENTITY_LIST_MAX],
        )
        by_text: dict[str, tuple[Any, dict[str, Any]]] = {}
        for entity_id, payload in cur.fetchall():
            data = payload.get("data") if isinstance(payload, dict) else None
            if isinstance(data, str) and normalize_entity(data) and normalize_entity(data) not in by_text:
                by_text[normalize_entity(data)] = (entity_id, payload)
        for entity_type, entity_text, vector in entities:
            match = by_text.get(normalize_entity(entity_text))
            if match is None:
                cur.execute(
                    sql.SQL(
                        "SELECT id, payload, vector <=> %s::vector FROM {} WHERE payload @> %s "
                        "ORDER BY 3 LIMIT 1"
                    ).format(table),
                    [_vector(vector), Jsonb(dict(scope))],
                )
                row = cur.fetchone()
                if row is not None and max(0.0, 1.0 - float(row[2])) >= ENTITY_MATCH:
                    match = (row[0], row[1])
            if match is not None:
                # Append in place, so a link a live agent adds to the same row meanwhile is kept (no
                # read-modify-write of the payload we selected above).
                cur.execute(
                    sql.SQL(
                        "UPDATE {} SET payload = jsonb_set(payload, '{{linked_memory_ids}}', "
                        "coalesce(payload->'linked_memory_ids', '[]'::jsonb) || to_jsonb(%s::text)) "
                        "WHERE id = %s "
                        "AND coalesce(jsonb_typeof(payload->'linked_memory_ids'), 'array') = 'array' "
                        "AND NOT coalesce(payload->'linked_memory_ids', '[]'::jsonb) ? %s"
                    ).format(table),
                    [memory_id, match[0], memory_id],
                )
                if cur.rowcount:
                    continue
                cur.execute(sql.SQL("SELECT 1 FROM {} WHERE id = %s").format(table), [match[0]])
                if cur.fetchone() is not None:
                    continue  # already linked (or a payload Mem0 would not touch either)
                # The row was deleted meanwhile (its last memory went): create the entity afresh.
            payload = {
                "data": entity_text,
                "entity_type": entity_type,
                "linked_memory_ids": [memory_id],
                **scope,
            }
            cur.execute(
                sql.SQL("INSERT INTO {} (id, vector, payload) VALUES (%s::uuid, %s::vector, %s)").format(
                    table
                ),
                [str(uuid.uuid4()), _vector(vector), Jsonb(payload)],
            )

    # ---- erase and probe -----------------------------------------------------------------------

    def erase(
        self, native_ids: Iterable[str], purge_history: bool, scopes: Iterable[Mapping[str, str]] = ()
    ) -> EraseResult:
        """Delete the memories, then erase their side copies (and the subject `scopes`' side rows). Running
        it again is harmless: deleted rows count 0.

        Main-store memories are selected by `native_ids` only (planned at dry run); `scopes` select side
        rows (entities, history) and never widen the main-store delete."""
        ids = sorted({_uuid(i) for i in native_ids})
        scopes = list(scopes)
        self._conninfo()
        main = self._main(ids, erase=True)
        return EraseResult(main, self._sides.erase(ids, scopes, purge_history))

    def probe(self, native_ids: Iterable[str], scopes: Iterable[Mapping[str, str]] = ()) -> EraseResult:
        """Count what `erase` with the same inputs would select (read-only)."""
        ids = sorted({_uuid(i) for i in native_ids})
        scopes = list(scopes)
        self._conninfo()
        return EraseResult(self._main(ids, erase=False), self._sides.probe(ids, scopes))

    def _main(self, ids: list[str], erase: bool) -> WriteResult:
        from psycopg import sql

        if not ids:
            return WriteResult("erased" if erase else "clean")
        conn = self._connection()  # ReadOnlyCredential propagates: a configuration error
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                if erase:
                    cur.execute(
                        sql.SQL("DELETE FROM {} WHERE id = ANY(%s::uuid[])").format(self._table()), [ids]
                    )
                    return WriteResult("erased", max(cur.rowcount, 0))
                cur.execute(
                    sql.SQL("SELECT count(*) FROM {} WHERE id = ANY(%s::uuid[])").format(self._table()), [ids]
                )
                left = int(cur.fetchone()[0])  # type: ignore[index]
                return WriteResult("remaining" if left else "clean", left)
        except Exception as exc:  # noqa: BLE001 - the class name goes on the receipt
            self.close()
            return WriteResult("error", error_class=type(exc).__name__)

    # ---- plumbing ------------------------------------------------------------------------------

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()
        self._sides.close()

    def _conninfo(self) -> str:
        conninfo = self._credentials.get("conninfo")
        if not isinstance(conninfo, str) or not conninfo:
            raise ValueError("write_credentials need a conninfo")
        return conninfo

    def _connection(self) -> psycopg.Connection[Any]:
        if self._conn is None or self._conn.closed:
            self._conn = connect_writable(self._conninfo())
        return self._conn

    def _table(self) -> psycopg.sql.Identifier:
        from psycopg import sql

        return sql.Identifier(_storeref.collection_name(self.config, "pgvector"))

    def _one(self, query: str, params: Sequence[object]) -> Sequence[Any] | None:
        from psycopg import sql

        conn = self._connection()
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                cur.execute(sql.SQL(query).format(table=self._table()), params)
                return cur.fetchone()
        except Exception:
            self.close()
            raise

    def _history_path(self) -> str:
        path = self._sides._history_path()
        if path is None:
            raise ValueError("restore needs history_db_path (Mem0's history file, writable)")
        return path

    def _version(self, path: str, memory_id: str, ref: str) -> _Version | None:
        """History row `ref`'s new text (as the connector's `get_version` reads it) and its actor."""
        if not Path(path).is_file():
            raise side_mod.SideStoreMissing()  # a missing mount, never "no such version"
        conn = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=HISTORY_TIMEOUT_S)
        try:
            row = conn.execute(
                "SELECT new_memory, actor_id, role FROM history "
                "WHERE id = ? AND memory_id = ? AND COALESCE(is_deleted, 0) = 0",
                (ref, memory_id),
            ).fetchone()
        finally:
            conn.close()
        if row is None or not isinstance(row[0], str):
            return None
        text = row[0]
        actor, role = (v if isinstance(v, str) and v else None for v in row[1:])
        return _Version(text, self.hasher.content(text), actor, role)

    @staticmethod
    def _add_history(
        path: str, memory_id: str, prev: str | None, text: str, payload: Mapping[str, Any]
    ) -> None:
        """Mem0 2.2.1 `SQLiteManager.add_history`, as `_update_memory` (UPDATE) or `_create_memory` (ADD,
        no previous text) calls it."""
        conn = sqlite3.connect(Path(path).as_uri() + "?mode=rw", uri=True, timeout=HISTORY_TIMEOUT_S)
        try:
            with conn:
                conn.execute(
                    "INSERT INTO history (id, memory_id, old_memory, new_memory, event, created_at, "
                    "updated_at, is_deleted, actor_id, role) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                    (
                        str(uuid.uuid4()),
                        memory_id,
                        prev,
                        text,
                        "UPDATE" if prev is not None else "ADD",
                        payload.get("created_at"),
                        payload.get("updated_at"),
                        payload.get("actor_id"),
                        payload.get("role"),
                    ),
                )
        finally:
            conn.close()

    def _embedder_obj(self) -> Embedder:
        if self._embedder is None:
            from mem0.utils.factory import EmbedderFactory  # type: ignore[import-untyped]

            raw = self.config.get("embedder") or {"provider": "openai", "config": {}}
            if not isinstance(raw, Mapping) or not isinstance(raw.get("provider"), str):
                raise ValueError("embedder must be {provider, config}, as in the agent's Mem0 config")
            cfg = dict(raw.get("config") or {})
            key = self._credentials.get("embedder_api_key")
            if isinstance(key, str) and key:
                cfg["api_key"] = key
            self._embedder = EmbedderFactory.create(raw["provider"], cfg, None)
        assert self._embedder is not None
        return self._embedder

    def _embed_many(self, items: list[tuple[str, str]]) -> list[list[float]]:
        """The embedding of each (text, Mem0 memory_action), one `embed_batch` call per action (Mem0's
        own default embeds one by one)."""
        embedder = self._embedder_obj()
        out: list[list[float] | None] = [None] * len(items)
        for action in sorted({a for _, a in items}):
            index = [i for i, (_, a) in enumerate(items) if a == action]
            texts = [items[i][0] for i in index]
            batch = getattr(embedder, "embed_batch", None)
            got = (
                list(batch(texts, action)) if callable(batch) else [embedder.embed(t, action) for t in texts]
            )
            if len(got) != len(texts):
                raise EmbeddingCountMismatch()
            for i, vector in zip(index, got, strict=True):
                out[i] = [float(v) for v in vector]
        return [v for v in out if v is not None]


__all__ = [
    "ABSENT",
    "EraseResult",
    "Mem0PgvectorWriter",
    "RestoreStep",
    "WriteResult",
    "mem0_payload",
    "new_payload",
    "normalize_entity",
]
