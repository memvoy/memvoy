"""Side-copy statements for a self-hosted Mem0 2.2.1 (pgvector + history file): templates for the
customer's export script (S3), and `script()`, the export itself. Never executed by Memvoy.

Mem0's own `delete` removes the collection row but leaves the memory's text in its side copies
(`memvoy_connectors.mem0_probe`). These statements remove what the probes count, with the same WHERE
clauses, so a verify after the customer runs them reads clean:
- `ENTITY_DELETE` then `ENTITY_UNLINK` (Postgres; `{table}` is the entity table as a `psycopg.sql`
  identifier, named parameters `ids` text[] of memory ids and `scopes` jsonb[] of subject scopes):
  Mem0's own rule for a deleted memory (drop its id from `linked_memory_ids`, delete the entity row when
  the list is empty), plus every entity row in a subject scope. One transaction.
- `history_deletes` and `messages_deletes` (SQLite, the history file): (statement, params) chunks. One
  transaction per file.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

from memvoy_connectors.mem0_probe import (
    IN_SUBJECT,
    LINKED,
    LINKS_SELECTED,
    history_selections,
    messages_selections,
)
from memvoy_export import _mem0_script

# The links left once the selected ids are dropped.
_REST = (
    f"(SELECT COALESCE(jsonb_agg(l), '[]'::jsonb) FROM jsonb_array_elements({LINKED}) l "
    "WHERE NOT COALESCE(lower(l #>> '{{}}') = ANY(%(ids)s::text[]), false))"
)
ENTITY_DELETE = f"DELETE FROM {{table}} WHERE {IN_SUBJECT} OR ({LINKS_SELECTED} AND {_REST} = '[]'::jsonb)"
ENTITY_UNLINK = (
    f"UPDATE {{table}} SET payload = jsonb_set(payload, '{{{{linked_memory_ids}}}}', {_REST}) "
    f"WHERE {LINKS_SELECTED}"
)


def history_deletes(
    ids: Sequence[str], subject: Sequence[Mapping[str, str]]
) -> list[tuple[str, list[object]]]:
    """The `history` rows of the memory ids and of the subjects' user_ids as actor."""
    return [
        (f"DELETE FROM history WHERE {where}", params) for where, params in history_selections(ids, subject)
    ]


def messages_deletes(subject: Sequence[Mapping[str, str]]) -> list[tuple[str, list[object]]]:
    """The `messages` rows in the subject scopes (none without a scope)."""
    return [(f"DELETE FROM messages WHERE {where}", params) for where, params in messages_selections(subject)]


def script(
    fmt: str, plan_id: str, items: Sequence[Mapping[str, object]], exported_at: datetime | None = None
) -> str:
    """The customer's script for a rollback of this store (`memvoy_export._mem0_script`). fmt "python"
    only; anything else raises ValueError("format_not_supported")."""
    if fmt != "python":
        raise ValueError("format_not_supported")
    return _mem0_script.script("mem0_pgvector", plan_id, items, exported_at)


__all__ = ["ENTITY_DELETE", "ENTITY_UNLINK", "history_deletes", "messages_deletes", "script"]
