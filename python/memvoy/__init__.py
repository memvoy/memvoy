"""Memvoy Python SDK: metadata-only capture of AI agent memory activity (design 9.11).

Importing reads configuration only; nothing starts until the first captured event (design 9.2).
"""

from __future__ import annotations

from collections.abc import Iterable

from . import _config, _storeref, context
from ._actions import action
from ._context import agent, run, source, wrap_executor
from ._errors import InvalidStoreRefError
from ._keys import Hasher, parse_hash_key
from ._version import __version__

__all__ = [
    "__version__",
    "action",
    "agent",
    "configure",
    "context",
    "flush",
    "run",
    "shutdown",
    "source",
    "store_ref",
    "wrap_executor",
]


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
    store_ref: str | None = None,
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
            "store_ref": store_ref,
            "disabled": disabled,
        }
    )


def flush(timeout: float = 0.5) -> bool:
    """Send queued events now and wait up to `timeout` seconds; call it at the end of a serverless
    handler. True when every event captured so far is accepted (also when nothing was captured). With
    several agent files, covers every agent's producer within the one `timeout`."""
    from . import _producer  # imported on first use: importing memvoy stays cheap (design 9.2)

    return _producer.flush_all(timeout)


def shutdown(timeout: float | None = None) -> None:
    """Stop capture for the rest of the process: send the queue for up to `timeout` seconds (default
    MEMVOY_SHUTDOWN_MS), spill the rest, close the producers (one per agent file in use) side by side
    within that one budget. Runs by itself at exit."""
    from . import _producer

    _producer.shutdown_all(timeout)


def store_ref(
    provider: str, config: object, *, hmac_key: str | None = None, override: str | None = None
) -> str | None:
    """The `store.ref` of a Mem0 vector store, exactly as the SDK and the connectors send it.

    `provider` and `config` are Mem0's `vector_store.provider` and `vector_store.config` (object or
    dict); for hosted Mem0, "mem0_platform" and the `MemoryClient` (or `{host, project_id}`).
    `hmac_key` and `override` default to MEMVOY_HMAC_KEY and MEMVOY_STORE_REF. Returns None
    when no hash key is configured. Raises ValueError for a malformed explicit key or override.
    Set the override when the agent and a connector reach the same database under different
    hostnames (rules: testdata/vectors/README.md).
    """
    settings = _config.current()
    if hmac_key is not None:
        hasher = Hasher(parse_hash_key(hmac_key))
    elif settings.hasher is not None:
        hasher = settings.hasher
    else:
        return None
    if override is not None:
        parsed = _storeref.parse_override(override)
        if parsed is None:
            raise InvalidStoreRefError("malformed store ref override")
    else:
        parsed = settings.store_ref
    return _storeref.store_ref(provider, config, hasher, parsed)


_config.load()
