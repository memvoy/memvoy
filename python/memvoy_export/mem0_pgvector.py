"""The export for a self-hosted Mem0 2.2.1 (pgvector + history file): `script()`, the customer's script
(S3), and the side-copy statements it runs. Never executed by Memvoy.

Mem0's own `delete` removes the collection row but leaves the memory's text in its side copies
(`memvoy_connectors.mem0_probe`). The script's purge_side items remove what the probes count, with the
same WHERE clauses, so a verify after the customer runs them reads clean:
- `ENTITY_DELETE` then `ENTITY_UNLINK` (Postgres, one transaction; `memvoy_export._mem0_script` documents
  the parameters), and `ENTITY_COUNT`, the rows they touch.
- `history_deletes` and `messages_deletes` (SQLite, the history file): (statement, params) chunks. One
  transaction per side copy.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

from memvoy_connectors.mem0_probe import history_selections, messages_selections
from memvoy_export import _mem0_script

ENTITY_COUNT = _mem0_script.ENTITY_COUNT
ENTITY_DELETE = _mem0_script.ENTITY_DELETE
ENTITY_UNLINK = _mem0_script.ENTITY_UNLINK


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
    fmt: str,
    plan_id: str,
    items: Sequence[Mapping[str, object]],
    exported_at: datetime | None = None,
    subjects: Sequence[Mapping[str, str]] | None = None,
) -> str:
    """The customer's script for a rollback or an erasure of this store (`memvoy_export._mem0_script`).
    `subjects`: the erasure's subject scopes, for purge_side items. fmt "python" only; anything else
    raises ValueError("format_not_supported")."""
    if fmt != "python":
        raise ValueError("format_not_supported")
    return _mem0_script.script("mem0_pgvector", plan_id, items, exported_at, subjects)


__all__ = ["ENTITY_COUNT", "ENTITY_DELETE", "ENTITY_UNLINK", "history_deletes", "messages_deletes", "script"]
