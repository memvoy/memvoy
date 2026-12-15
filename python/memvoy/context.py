"""`memvoy.context.copy()` (design 9.5): a copy of the current context, including memvoy.agent(),
memvoy.run() and memvoy.source() scopes, for code that hands work to its own threads.

    ctx = memvoy.context.copy()
    threading.Thread(target=ctx.run, args=(work,)).start()

For concurrent.futures pools, `memvoy.wrap_executor(pool)` does this for every submitted task.
"""

from __future__ import annotations

import contextvars

__all__ = ["copy"]


def copy() -> contextvars.Context:
    """Same as contextvars.copy_context(); all memvoy context lives in context variables."""
    return contextvars.copy_context()
