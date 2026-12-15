"""Checks that apply to every test module."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from test_sdk_sender import DROPPED_PAST_HIGHEST


@pytest.fixture(autouse=True)
def dropped_within_highest_seq() -> Iterator[None]:
    """No batch sent to a test collector reports a dropped seq above its highest_seq_assigned (the
    platform collector rejects such a batch whole, memvoy-platform #55). Checked at setup too, so a
    batch that a lingering producer thread sent after the previous test's teardown is not lost."""
    leaked = list(DROPPED_PAST_HIGHEST)
    DROPPED_PAST_HIGHEST.clear()  # report a leak once, not in every later test
    assert not leaked, "a batch sent after the previous test reported dropped seqs past highest_seq_assigned"
    yield
    assert not DROPPED_PAST_HIGHEST, "a batch reported dropped seqs past highest_seq_assigned"
