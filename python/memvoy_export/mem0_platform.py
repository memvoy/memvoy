"""The customer's script for a rollback of a hosted Mem0 store (S3; `memvoy_export._mem0_script`). Never
executed by Memvoy."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime

from memvoy_export import _mem0_script


def script(
    fmt: str, plan_id: str, items: Sequence[Mapping[str, object]], exported_at: datetime | None = None
) -> str:
    """fmt "python" (Mem0's MemoryClient). "curl" is not built yet: ValueError("format_not_supported")."""
    if fmt != "python":
        raise ValueError("format_not_supported")
    return _mem0_script.script("mem0_platform", plan_id, items, exported_at)


__all__ = ["script"]
