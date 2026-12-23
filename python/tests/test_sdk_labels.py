"""Content labels (memvoy._labels, F2 zero-setup; hub specs/f2-minimal-setup-server.md §1) and their
place on memory.write outputs."""

from __future__ import annotations

import mem0
import pytest
from test_sdk_detect import corpus_cases, generated_cases
from test_sdk_mem0 import MEM_ID, USER, make, valid
from test_sdk_mem0 import fake_mem0 as _fake_mem0  # noqa: F401 - fixtures, registered by their own names
from test_sdk_mem0 import producer as _mem0_producer  # noqa: F401

from memvoy import _detect, _labels
from memvoy.mem0 import Memory

FILLER = "lorem ipsum dolor sit amet "  # matches no detector


def filler(n: int) -> str:
    return (FILLER * (n // len(FILLER) + 1))[:n]


def test_the_scan_is_the_detectors_and_stops_at_max_chars():
    for text, expect, _ in corpus_cases() + generated_cases():
        assert _labels.scan(text) == expect
    secret = "AKIA" + "Q" * 15 + "2"  # an AWS access key id shape (base32 body)
    assert _labels.scan(filler(50_000) + " " + secret, max_chars=40_000) == {}
    assert _labels.scan(filler(50_000) + " " + secret) == {"credential": "high"}


def test_wire_is_the_schema_shape_in_enum_order():
    assert _labels.wire({"phone": "low", "credential": "high"}) == [
        {"category": "credential", "confidence": "high"},
        {"category": "phone", "confidence": "low"},
    ]
    assert _labels.wire({}) == []


# ---- on memory.write ------------------------------------------------------------------------------------

STORED = "Ana's email is ana.lopez@example.com"  # what Mem0 stored (it rewrites the input)


@pytest.fixture
def mem(_mem0_producer, _fake_mem0, monkeypatch):  # noqa: F811 - the imported fixtures, by name
    result = {"results": [{"id": MEM_ID, "memory": STORED, "event": "ADD"},
                          {"id": "m-2", "memory": "likes green tea", "event": "ADD"},
                          {"id": "m-3", "memory": "old fact", "event": "DELETE"}]}  # fmt: skip
    monkeypatch.setattr(mem0.Memory, "add", lambda self, messages, **kw: result)
    return _mem0_producer


def writes(producer) -> list[dict]:
    return [e for e in producer.events if e["kind"] == "memory.write"]


def test_add_labels_each_stored_text_and_not_a_delete(mem):
    make(Memory).add("my email is ANA.LOPEZ@EXAMPLE.COM, call me", user_id=USER)
    (write,) = writes(mem)
    valid(mem.events)
    assert [o.get("labels") for o in write["outputs"]] == [
        [{"category": "email", "confidence": "high"}], [], None]  # fmt: skip
    assert all("labels" not in i for i in write["inputs"])  # inputs are not what a read returns


def test_update_labels_the_new_text(mem):
    make(Memory).update(MEM_ID, text="reach me at +14155550123")
    (write,) = writes(mem)
    valid(mem.events)
    assert write["outputs"][0]["labels"] == [{"category": "phone", "confidence": "high"}]


def test_a_detector_failure_leaves_labels_out(mem, monkeypatch):
    monkeypatch.setattr(_detect, "detect", lambda *a, **k: 1 / 0)
    make(Memory).add("x", user_id=USER)
    (write,) = writes(mem)
    assert all("labels" not in o for o in write["outputs"])  # absent: not scanned (never [] = clean)
    assert write["outputs"][0]["content_hash"]  # the rest of the event is unchanged
