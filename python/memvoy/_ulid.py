"""ULIDs (design 5.1): 48-bit millisecond timestamp + 80 random bits, Crockford base32, 26 characters."""

from __future__ import annotations

import os
import time

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def new_ulid(now_ms: int | None = None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    n = ((ms & ((1 << 48) - 1)) << 80) | int.from_bytes(os.urandom(10), "big")
    return "".join(_ALPHABET[(n >> shift) & 31] for shift in range(125, -1, -5))
