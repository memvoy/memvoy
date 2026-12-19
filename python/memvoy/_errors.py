"""Exception classes raised inside the SDK. Messages are constant strings (CONVENTIONS P3, M3)."""

from __future__ import annotations


class MemvoyError(Exception):
    """Base class for SDK errors. Never raised into the caller's store call (except AddGuardError)."""


class AddGuardError(MemvoyError, PermissionError):
    """The one SDK error raised into a store call: Mem0's add cannot be guarded while blocking enforces
    (F2), so it is refused before Mem0 runs. Its vector store's `search` could not be wrapped."""


class InvalidHashKeyError(MemvoyError, ValueError):
    """MEMVOY_HMAC_KEY (or an old key) is not a well-formed mvk1 string."""


class InvalidStoreRefError(MemvoyError, ValueError):
    """MEMVOY_STORE_REF (or an explicit override) is not a ref or a list of collection=ref pairs."""


class HashInputError(MemvoyError):
    """A value cannot be hashed (lone surrogate, non-JSON number, nesting too deep, wrong type)."""


class InvalidEventError(MemvoyError):
    """An event builder produced something that is not a non-empty JSON object without `seq`."""


class RequestDeadlineError(MemvoyError, TimeoutError):
    """A collector request exceeded its whole-request deadline (design 9.8)."""


class SpillFullError(MemvoyError):
    """A spill write would pass MEMVOY_SPILL_MAX_MB or the 1,024 MB directory cap (design 9.8)."""


class SpillCorruptError(MemvoyError, ValueError):
    """A spill file has a bad header or frame; the rest of it cannot be trusted."""


class NotUtf8Error(MemvoyError, ValueError):
    """A memory file is not valid UTF-8, so it has no sections."""
