"""Memvoy Python SDK: metadata-only capture of AI agent memory activity (design 9.11).

Importing reads configuration only; nothing starts until the first captured event (design 9.2).
"""

from __future__ import annotations

from collections.abc import Iterable

from . import _config, context
from ._context import agent, run, source, wrap_executor
from ._version import __version__

__all__ = ["__version__", "agent", "configure", "context", "run", "source", "wrap_executor"]


def configure(
    *,
    endpoint: str | None = None,
    token: str | None = None,
    hmac_key: str | None = None,
    hmac_keys_old: str | None = None,
    agent: str | None = None,
    auto: str | Iterable[str] | None = None,
    source_metadata_key: str | None = None,
    queue_events: int | None = None,
    batch_events: int | None = None,
    flush_ms: int | None = None,
    spill_dir: str | None = None,
    spill_max_mb: int | None = None,
    shutdown_ms: int | None = None,
    handle_sigterm: bool | None = None,
    tls_ca: str | None = None,
    disabled: bool | None = None,
) -> None:
    """Override MEMVOY_* environment settings (design 9.1). Arguments left as None keep the env value.

    Never raises for bad values: a missing or malformed endpoint, token or key logs one warning and
    turns the SDK into a pass-through.
    """
    _config.configure(
        {
            "endpoint": endpoint,
            "token": token,
            "hmac_key": hmac_key,
            "hmac_keys_old": hmac_keys_old,
            "agent": agent,
            "auto": auto,
            "source_metadata_key": source_metadata_key,
            "queue_events": queue_events,
            "batch_events": batch_events,
            "flush_ms": flush_ms,
            "spill_dir": spill_dir,
            "spill_max_mb": spill_max_mb,
            "shutdown_ms": shutdown_ms,
            "handle_sigterm": handle_sigterm,
            "tls_ca": tls_ca,
            "disabled": disabled,
        }
    )


_config.load()
