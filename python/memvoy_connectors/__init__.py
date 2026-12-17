"""Memvoy connectors: read-only inventory and change following for memory stores (design 10).

Install with `pip install memvoy[connectors]`. The data-plane host loads a connector class by name with
`load()`, builds one `Emitter` per connector instance, runs the connector's calls and emits what they
return.
"""

from __future__ import annotations

from .contract import (
    OBSERVE_BATCH,
    PAUSE,
    UNKNOWN,
    Capabilities,
    ChangeBatch,
    Connector,
    CursorInvalid,
    Observation,
    Pause,
    Record,
    ScopeInfo,
    SideCopy,
    Throttle,
)
from .emitter import Builder, Emitter, utc_ts

__version__ = "0.0.0"

__all__ = [
    "Builder",
    "Capabilities",
    "ChangeBatch",
    "Connector",
    "CursorInvalid",
    "Emitter",
    "OBSERVE_BATCH",
    "Observation",
    "PAUSE",
    "UNKNOWN",
    "Pause",
    "Record",
    "ScopeInfo",
    "SideCopy",
    "Throttle",
    "load",
    "register",
    "utc_ts",
]

_registry: dict[str, type[Connector]] = {}


def register(cls: type[Connector]) -> type[Connector]:
    """Add a connector class under its `name` (usable as a class decorator)."""
    existing = _registry.get(cls.name)
    if existing is not None and existing is not cls:
        raise ValueError("connector name already registered")
    _registry[cls.name] = cls
    return cls


def load(name: str) -> type[Connector]:
    """The connector class registered as `name`, e.g. "mem0_pgvector", "mem0_platform" or "git"; KeyError
    if unknown."""
    return _registry[name]


# Registers "git", "mem0_pgvector" (psycopg is imported lazily) and "mem0_platform" (stdlib HTTP).
from . import git, mem0_pgvector, mem0_platform  # noqa: E402,F401
