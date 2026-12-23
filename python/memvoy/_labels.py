"""Content labels (F2 zero-setup, hub specs/f2-minimal-setup-server.md §1): which sensitive categories a
text holds, as `[{category, confidence}]`, from `_detect`. Never the text, a span or a count."""

from __future__ import annotations

from collections.abc import Callable, Collection

from . import _detect

WRITE_MAX_CHARS = 1_000_000  # write-time labels scan at most this much text (spec §1)


def scan(
    text: str,
    categories: Collection[str] = _detect.CATEGORIES,
    max_chars: int = WRITE_MAX_CHARS,
    pace: Callable[[], None] | None = None,
) -> dict[str, str]:
    """Category -> confidence over text[:max_chars], as one detector call says, in windows (`pace` before
    each: the sender thread hands the GIL back there; P1, sender-caused lock wait <= 5 ms)."""
    return _detect.detect_windows(text, categories, max_chars, pace)


def wire(found: dict[str, str]) -> list[dict[str, str]]:
    """The schema's `labels` (defs content_labels): one entry per category, in the enum's order."""
    return [{"category": c, "confidence": found[c]} for c in _detect.CATEGORIES if c in found]
