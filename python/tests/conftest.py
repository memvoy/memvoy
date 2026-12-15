"""Checks that apply to every test module."""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest
from test_sdk_sender import DROPPED_PAST_HIGHEST

LATE_POST_WAIT_S = 0.5


def _check_dropped_within_highest(when: str) -> None:
    """No batch sent to a test collector reports a dropped seq above its highest_seq_assigned (the
    platform collector rejects such a batch whole, memvoy-platform #55). Each entry names the test
    that created the collector; entries are cleared once reported, so no other test is blamed."""
    bad = list(DROPPED_PAST_HIGHEST)
    DROPPED_PAST_HIGHEST.clear()
    tests = sorted({test for test, _ in bad})
    assert not bad, f"{when}: a batch reported dropped seqs past highest_seq_assigned (collector of {tests})"


@pytest.fixture(scope="session", autouse=True)
def dropped_within_highest_seq_at_session_end() -> Iterator[None]:
    yield
    time.sleep(LATE_POST_WAIT_S)  # a producer thread that outlived its test may still be sending
    _check_dropped_within_highest("after the last test")


@pytest.fixture(autouse=True)
def dropped_within_highest_seq() -> Iterator[None]:
    _check_dropped_within_highest("before this test (sent late by an earlier one)")
    yield
    _check_dropped_within_highest("during this test")
