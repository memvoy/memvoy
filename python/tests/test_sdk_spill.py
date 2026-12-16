"""Spill files, orphan pickup and dropped ranges (issue #25, design 9.8, criterion 5)."""

from __future__ import annotations

import json
import os
import random
import signal
import socket
import stat
import struct
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest
import zstandard
from test_sdk_sender import BATCH, KEY, TOKEN, Collector, eventually, next_round

from memvoy import _config, _events, _producer, _spill
from memvoy._errors import SpillCorruptError

pytestmark = pytest.mark.skipif(_spill.fcntl is None, reason="spill files need fcntl")

OUTAGE = (503, {"Retry-After": "0"}, b"")
ORPHAN_ID = "01ORPHAN0000000000000000AA"
MINE_ID = "01ZMINE00000000000000000AA"


@pytest.fixture
def collector():
    c = Collector()
    yield c
    c.server.shutdown()


def settings(url: str, spill_dir: Path, **extra: object) -> _config.Settings:
    env = {"MEMVOY_ENDPOINT": url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = str(spill_dir)
    return _config.resolve(env, dict({"agent": "support", "flush_ms": 10}, **extra))


def make(url: str, spill_dir: Path, **extra: object) -> _producer.Producer:
    p = _producer.Producer(settings(url, spill_dir, **extra), rng=random.Random(5), backoff_base_s=0.01)
    p._heartbeat_s = 60.0
    return p


def event(i: int) -> dict[str, object]:
    return {"kind": "run.start", "ts": "2026-12-12T15:02:11.204113Z", "agent": "support",
            "run": {"ref": f"run-{i}", "link_source": "explicit"}, "framework": "none"}  # fmt: skip


def frames(path: Path) -> tuple[dict, list[dict]]:
    raw = path.read_bytes()
    head, rest = raw.split(b"\n", 1)
    out, pos = [], 0
    while pos < len(rest):
        n = int.from_bytes(rest[pos : pos + 4], "big")
        out.append(json.loads(zstandard.ZstdDecompressor().decompress(rest[pos + 4 : pos + 4 + n])))
        pos += 4 + n
    return json.loads(head), out


def dropped_seqs(batches: list[dict]) -> set[int]:
    return {s for b in batches for a, z in b["batch"]["dropped"] for s in range(a, z + 1)}


def test_outage_spills_then_replays_as_spill_priority(collector, tmp_path):
    spill_dir = tmp_path / "spill"
    collector.script.extend([OUTAGE] * 5)
    p = make(collector.url, spill_dir, batch_events=4)
    p.start()
    try:
        for i in range(10):
            p.capture(event(i))
        eventually(lambda: sorted(collector.accepted_seqs()) == list(range(10)))
        assert any(b["batch"]["priority"] == "spill" for b in collector.batches if b["_status"] == 202)
        for b in collector.batches:
            b.pop("_status")
            BATCH.validate(b)
            assert b["producer"]["id"] == p.id
        eventually(lambda: p.status()["spill_bytes"] == 0)  # cut back to its header once replayed
        assert p.status()["dropped"] == 0 and p.status()["in_flight"] == 0
    finally:
        p.stop()
    assert list(spill_dir.iterdir()) == []  # an empty own file is deleted on stop


def test_spill_file_is_private_metadata_with_producer_header(tmp_path):
    spill_dir = tmp_path / "spill"
    p = make("http://127.0.0.1:9", spill_dir)
    for i in range(3):
        p.capture(event(i))
    p._spill_batch(_producer._Batch(p._take()))
    path = spill_dir / (p.id + ".spill")
    assert stat.S_IMODE(spill_dir.stat().st_mode) == 0o700 and stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_bytes()
    assert TOKEN.encode() not in raw and KEY.encode() not in raw
    header, [frame] = frames(path)
    assert header == {"v": 1, "destination": p._destination(), "producer": p._header()}
    assert [e["seq"] for e in frame["events"]] == [0, 1, 2] and frame["highest_seq_assigned"] == 2
    assert p.status()["in_flight"] == 0
    assert p.status()["spill_bytes"] == len(raw) - raw.index(b"\n") - 1
    p.stop()
    assert path.exists()  # still holds events: left for the next process


def test_existing_loose_directory_is_tightened(tmp_path):
    spill_dir = tmp_path / "spill"
    spill_dir.mkdir(mode=0o755)
    os.chmod(spill_dir, 0o755)
    _spill.ensure_dir(str(spill_dir))
    assert stat.S_IMODE(spill_dir.stat().st_mode) == 0o700


def test_spill_full_reports_exact_dropped_ranges(collector, tmp_path, monkeypatch):
    spill_dir = tmp_path / "spill"
    monkeypatch.setattr(_spill, "DIR_CAP_BYTES", 900)  # room for the header and a few frames
    collector.script.extend([OUTAGE] * 4)
    p = make(collector.url, spill_dir, batch_events=2)
    p.start()
    try:
        for i in range(60):
            p.capture(event(i))
        eventually(lambda: p.status()["dropped"] > 0)
        eventually(lambda: set(collector.accepted_seqs()) | dropped_seqs(collector.batches) >= set(range(60)))
        accepted, dropped = set(collector.accepted_seqs()), dropped_seqs(collector.batches)
        assert accepted and dropped and not accepted & dropped
        assert len(dropped) == p.status()["dropped"]
    finally:
        p.stop()


def test_spill_unwritable_drops_with_exact_ranges(collector, tmp_path):
    spill_dir = tmp_path / "spill"
    spill_dir.write_bytes(b"")  # a file where the directory should be
    collector.script.append(OUTAGE)
    p = make(collector.url, spill_dir, batch_events=5)
    p.start()
    try:
        for i in range(5):
            p.capture(event(i))
        collector.wait_for(lambda bs: len(bs) == 2)  # the failed batch, then a probe once backoff ends
        failed, probe = collector.batches
        assert failed["_status"] == 503 and [e["seq"] for e in failed["events"]] == [0, 1, 2, 3, 4]
        assert probe["_status"] == 202 and probe["events"] == [] and probe["batch"]["dropped"] == [[0, 4]]
        assert p.status()["dropped"] == 5
        p.capture(event(5))
        collector.wait_for(lambda bs: len(bs) == 3)
        assert collector.batches[2]["batch"]["dropped"] == []  # acknowledged by the probe's 202
    finally:
        p.stop()


CRASHER = textwrap.dedent(
    """
    import json, os, sys, time
    from memvoy import _config, _producer
    env = {k: v for k, v in os.environ.items() if k.startswith("MEMVOY_")}
    p = _producer.Producer(_config.resolve(env, {"agent": "support", "flush_ms": 10, "batch_events": 3}),
                           backoff_base_s=0.01)
    p.start()
    for i in range(int(sys.argv[1])):
        p.capture(json.loads(sys.argv[2]) | {"run": {"ref": "run-%d" % i, "link_source": "explicit"}})
    while p.status()["queued"] or p.status()["in_flight"]:
        time.sleep(0.01)
    print(p.id, flush=True)
    time.sleep(60)
    """
)


def test_kill_9_orphan_is_uploaded_under_the_old_producer_id(collector, tmp_path):
    spill_dir = tmp_path / "spill"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        down = f"http://127.0.0.1:{s.getsockname()[1]}"  # closed port: every send fails
    env = dict(os.environ, MEMVOY_ENDPOINT=down, MEMVOY_TOKEN=TOKEN, MEMVOY_HMAC_KEY=KEY)
    env["MEMVOY_SPILL_DIR"] = str(spill_dir)
    proc = subprocess.Popen(
        [sys.executable, "-c", CRASHER, "7", json.dumps(event(0))], env=env, stdout=subprocess.PIPE, text=True
    )
    try:
        assert proc.stdout is not None
        old_id = proc.stdout.readline().strip()
        orphan = spill_dir / (old_id + ".spill")
        assert orphan.exists()
        # While its owner lives, nobody adopts the file.
        assert _spill.find_orphan(str(spill_dir), None, _spill.destination(TOKEN)) is None
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait()

    p = make(collector.url, spill_dir)
    p.start()
    try:
        collector.wait_for(lambda bs: sum(len(b["events"]) for b in bs if b["producer"]["id"] == old_id) == 7)
        eventually(lambda: not orphan.exists())
        mine = [b for b in collector.batches if b["producer"]["id"] == old_id]
        assert sorted(e["seq"] for b in mine for e in b["events"]) == list(range(7))
        for b in mine:
            assert b["batch"]["priority"] == "spill" and b["batch"]["highest_seq_assigned"] == 6
            assert b["producer"]["agent"] == "support" and b.pop("_status") == 202
            BATCH.validate(b)
        assert p.id != old_id and p.status()["dropped"] == 0
    finally:
        p.stop()


def write_orphan(spill_dir: Path, header: bytes, body: bytes, name: str = ORPHAN_ID) -> Path:
    spill_dir.mkdir(mode=0o700, exist_ok=True)
    path = spill_dir / (name + ".spill")
    path.write_bytes(header + body)
    return path


def test_torn_last_frame_is_ignored_and_file_deleted(collector, tmp_path):
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    producer = dict(donor._header(), id="01ORPHAN0000000000000000AA")
    zc = zstandard.ZstdCompressor()
    good = _spill.encode_frame(zc, [(0, b'{"seq":0,"kind":"run.start"}')], 3, [[1, 2]])
    torn = _spill.encode_frame(zc, [(3, b'{"seq":3,"kind":"run.start"}')], 3, [])
    header = {"v": 1, "destination": donor._destination(), "producer": producer}
    path = write_orphan(spill_dir, json.dumps(header).encode() + b"\n", good + torn[:-3])
    p = make(collector.url, spill_dir)
    p.start()
    try:
        collector.wait_for(lambda bs: len(bs) == 1)
        eventually(lambda: not path.exists())
        b = collector.batches[0]
        assert b["producer"]["id"] == producer["id"] and [e["seq"] for e in b["events"]] == [0]
        assert b["batch"]["dropped"] == [[1, 2]] and b["batch"]["highest_seq_assigned"] == 3
    finally:
        p.stop()


BAD_HEADERS = [
    b"not json\n",
    b'{"v":1,"destination":"x","producer":{"kind":"sdk"}}\n',
    b'{"v":1,"producer":{"id":"01ORPHAN0000000000000000AA"}}\n',
    b'{"destination":"x","producer":{"id":"01ORPHAN0000000000000000AA"}}\n',
    b'{"id":"01ORPHAN0000000000000000AA","kind":"sdk"}\n',
    b"",
]


@pytest.mark.parametrize(
    "header", BAD_HEADERS, ids=["junk", "no-id", "no-dest", "no-version", "bare-producer", "empty"]
)
def test_orphan_without_a_valid_header_is_deleted_unsent(collector, tmp_path, header, caplog):
    spill_dir = tmp_path / "spill"
    path = write_orphan(spill_dir, header, b"\x00\x00\x00\x05abcde")
    stale = spill_dir / "01STALE00000000000000000AA.spill.tmp"
    stale.write_bytes(b"{}\n")
    old = stale.stat().st_mtime - _spill.STALE_TMP_S - 1
    os.utime(stale, (old, old))
    young = spill_dir / "01YOUNG00000000000000000AA.spill.tmp"  # maybe between create and flock
    young.write_bytes(b"")
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists() and not stale.exists())
        assert collector.batches == [] and young.exists()
        logged = f"deleted 1 spill file(s), {len(header) + 9} bytes: unreadable header"
        eventually(lambda: logged in caplog.text)  # written once the scan returns
    finally:
        p.stop()


def test_newer_format_version_is_left_alone(tmp_path, caplog):
    """An older SDK sharing the directory with a newer one must not delete the newer one's files."""
    spill_dir = tmp_path / "spill"
    donor = make("http://127.0.0.1:9", tmp_path / "unused")
    header = {"v": 2, "destination": donor._destination(), "producer": dict(donor._header(), id=ORPHAN_ID)}
    path = write_orphan(spill_dir, json.dumps(header).encode() + b"\n", frame_of(range(3)))
    assert _spill.find_orphan(str(spill_dir), None, donor._destination()) is None
    assert path.exists() and "deleted" not in caplog.text
    found = _spill.find_orphan(str(spill_dir), None, donor._destination())  # still unlocked
    assert found is None and _spill.SpillFile.adopt(str(path)) is not None


def test_deletions_are_one_warning_per_scan(tmp_path, caplog):
    spill_dir = tmp_path / "spill"
    for i in range(5):
        write_orphan(spill_dir, b"junk\n", b"\x00" * 10, name=f"01JUNK{i:020d}")
    assert _spill.find_orphan(str(spill_dir), None, "dest") is None
    assert list(spill_dir.iterdir()) == []
    assert [r.getMessage() for r in caplog.records] == [
        "memvoy: deleted 5 spill file(s), 75 bytes: unreadable header"
    ]


def test_orphan_of_another_token_is_left_for_its_owner(collector, tmp_path):
    """Two services share the spill directory with different tokens: neither uploads the other's
    events (the collector would reject them, or file them under the wrong token)."""
    spill_dir = tmp_path / "spill"
    p = make(collector.url, spill_dir)
    zc = zstandard.ZstdCompressor()
    frame = _spill.encode_frame(zc, [(0, json.dumps(dict(event(0), seq=0)).encode())], 0, [])
    other = _spill.destination("mv_ingest_other")

    def write(name: str, dest: str) -> Path:
        header = {"v": 1, "destination": dest, "producer": dict(p._header(), id=name)}
        return write_orphan(spill_dir, json.dumps(header).encode() + b"\n", frame, name)

    foreign = write("01OTHER00000000000000000AA", other)
    mine = write(MINE_ID, p._destination())  # sorted after the foreign file
    assert _spill.destination(TOKEN) == p._destination() != other and TOKEN not in p._destination()
    p.start()
    try:
        collector.wait_for(lambda bs: any(b["producer"]["id"] == MINE_ID for b in bs))
        eventually(lambda: not mine.exists())
        assert {b["producer"]["id"] for b in collector.batches if b["events"]} == {MINE_ID}
        assert foreign.read_bytes().endswith(frame)  # untouched, still there
        # It is unlocked again: its owner's next process can adopt it.
        found = _spill.find_orphan(str(spill_dir), None, other)
        assert found is not None and found.producer["id"] == "01OTHER00000000000000000AA" and found.pending
        found.close(unlink=False)
    finally:
        p.stop()


def test_foreign_orphan_unused_for_a_day_is_deleted(tmp_path, caplog):
    """After a token rotation nobody can upload the old token's files: they must not hold the 1 GB
    directory cap forever."""
    spill_dir = tmp_path / "spill"
    donor = make("http://127.0.0.1:9", tmp_path / "unused")
    header = {
        "v": 1,
        "destination": _spill.destination("mv_ingest_old"),
        "producer": dict(donor._header(), id=ORPHAN_ID),
    }
    path = write_orphan(spill_dir, json.dumps(header).encode() + b"\n", frame_of(range(3)))
    assert _spill.find_orphan(str(spill_dir), None, donor._destination()) is None
    assert path.exists()  # a recent foreign file is kept for its owner
    old = path.stat().st_mtime - _spill.FOREIGN_TTL_S - 1
    os.utime(path, (old, old))
    assert _spill.find_orphan(str(spill_dir), None, donor._destination()) is None
    assert not path.exists()
    assert "another ingest token" in caplog.text


def seq_event(seq: int) -> tuple[int, bytes]:
    return seq, json.dumps(dict(event(seq), seq=seq), separators=(",", ":")).encode()


def own_orphan(spill_dir: Path, donor: _producer.Producer, frames: list[bytes]) -> Path:
    """An orphan written with the test token, holding `frames` (encoded, or raw bytes)."""
    header = {"v": 1, "destination": donor._destination(), "producer": dict(donor._header(), id=ORPHAN_ID)}
    return write_orphan(spill_dir, json.dumps(header).encode() + b"\n", b"".join(frames))


def frame_of(seqs: range | list[int], highest: int = 29) -> bytes:
    return _spill.encode_frame(zstandard.ZstdCompressor(), [seq_event(s) for s in seqs], highest, [])


def uploaded(collector: Collector, producer_id: str) -> list[int]:
    return sorted(
        e["seq"]
        for b in collector.batches
        if b["_status"] == 202 and b["producer"]["id"] == producer_id
        for e in b["events"]
    )


def test_replay_chunks_never_exceed_the_batch_size(tmp_path):
    """Frames of 299 and 500 events with MEMVOY_BATCH_EVENTS=500 replay as two batches, not one of 799
    (over the batch.json limit of 500, which a collector rejects)."""
    spill_dir = tmp_path / "spill"
    donor = make("http://127.0.0.1:9", tmp_path / "unused", batch_events=500)
    sizes = [299, 500, 1, 600, 2]  # 600: a frame written by a producer with a bigger batch size
    frames, start = [], 0
    for n in sizes:
        frames.append(frame_of(range(start, start + n), start + n - 1))
        start += n
    path = own_orphan(spill_dir, donor, frames)
    found = _spill.find_orphan(str(spill_dir), None, donor._destination())
    assert found is not None and found.path == str(path)
    got = []
    while (chunk := found.read(500)) is not None:
        got.append(len(chunk.events))
        found.advance(chunk.end)
    found.close(unlink=False)
    assert got == [299, 500, 1, 600, 2]


DAMAGED = {
    "undecodable": struct.pack(">I", 5) + b"xxxxx",
    "wrong-shape": (lambda z: struct.pack(">I", len(z)) + z)(
        zstandard.ZstdCompressor().compress(
            b'{"highest_seq_assigned":1,"dropped":[],"events":[{"no_seq":1}]}'
        )
    ),
}


@pytest.mark.parametrize("bad", DAMAGED.values(), ids=DAMAGED.keys())
def test_damaged_frame_is_skipped_and_the_rest_uploaded(collector, tmp_path, bad):
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    path = own_orphan(spill_dir, donor, [frame_of(range(0, 10)), bad, frame_of(range(20, 30))])
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists())
        assert uploaded(collector, ORPHAN_ID) == [*range(0, 10), *range(20, 30)]
    finally:
        p.stop()


@pytest.mark.parametrize("length", [0, 2**31], ids=["zero", "huge"])
def test_impossible_frame_length_keeps_the_frames_before_it(collector, tmp_path, length):
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    path = own_orphan(
        spill_dir, donor, [frame_of(range(0, 10)), struct.pack(">I", length), frame_of(range(20, 30))]
    )
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists())
        assert uploaded(collector, ORPHAN_ID) == list(range(10))  # nothing after it can be located
    finally:
        p.stop()


def test_orphan_split_by_413_is_kept_until_every_half_is_delivered(collector, tmp_path):
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    path = own_orphan(spill_dir, donor, [frame_of(range(0, 10))])
    collector.script.extend([(413, {}, b""), (503, {"Retry-After": "0"}, b"")])
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists())
        assert set(uploaded(collector, ORPHAN_ID)) == set(range(10))  # a resent half is a duplicate
    finally:
        p.stop()


def test_rejected_orphan_batch_stays_in_its_file_and_is_retried(collector, tmp_path):
    """briefs/sdk-capabilities.md: a 400 is never a discard, for a dead producer's file too."""
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    path = own_orphan(spill_dir, donor, [frame_of(range(0, 10)), frame_of(range(10, 20))])
    collector.script.append((400, {}, b'{"error":"schema_invalid"}'))
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists())
        mine = [b for b in collector.batches if b["producer"]["id"] == ORPHAN_ID]
        assert [b["_status"] for b in mine][0] == 400
        assert set(uploaded(collector, ORPHAN_ID)) == set(range(20))
        assert all(b["batch"]["dropped"] == [] for b in mine)
    finally:
        p.stop()


def test_orphan_with_a_poison_event_is_finished_and_the_event_held(collector, tmp_path):
    """Review of memvoy#79 finding 3: a dead producer's file with one event the collector refuses is
    still uploaded and deleted; that event is held under the dead producer's id, not reported lost,
    and goes out (under that id) once the collector takes it."""
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    path = own_orphan(spill_dir, donor, [frame_of(range(0, 10)), frame_of(range(10, 20))])
    bad = b'{"error":"kind_not_allowed","event_seq":13}'
    collector.refuse = lambda b: (400, {}, bad) if any(e["seq"] == 13 for e in b["events"]) else None
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists())
        assert uploaded(collector, ORPHAN_ID) == [s for s in range(20) if s != 13]
        mine = [b for b in collector.batches if b["producer"]["id"] == ORPHAN_ID]
        assert all(b["batch"]["dropped"] == [] for b in mine)  # not a gap
        eventually(lambda: p.status()["held"] == 1)
        [held] = p._held.values()
        assert held.producer["id"] == ORPHAN_ID and os.path.exists(held.path)
        collector.refuse = None
        next_round(p)
        eventually(lambda: 13 in uploaded(collector, ORPHAN_ID))
        late = [b for b in collector.batches if b["_status"] == 202 and 13 in [e["seq"] for e in b["events"]]]
        assert late[0]["producer"]["id"] == ORPHAN_ID and late[0]["batch"]["priority"] == "spill"
        eventually(lambda: p._held == {} and not os.path.exists(held.path))
    finally:
        p.stop()


def held_paths(spill_dir: Path) -> list[Path]:
    return sorted(f for f in spill_dir.iterdir() if ".held." in f.name and f.name.endswith(".spill"))


def held_seqs(path: Path) -> list[int]:
    _, fs = frames(path)
    return sorted(e["seq"] for f in fs for e in f["events"])


def age(path: Path, seconds: float = 2 * 3600.0) -> None:
    t = time.time() - seconds
    os.utime(path, (t, t))


def refuse_seq(*seqs: int):
    def refuse(b):
        bad = [e["seq"] for e in b["events"] if e["seq"] in seqs]
        return (400, {}, b'{"error":"schema_invalid","event_seq":%d}' % bad[0]) if bad else None

    return refuse


def test_held_events_outlive_the_process(collector, tmp_path):
    """A held event is never lost at exit: its file stays (no close(final_seq) is sent), and a later
    process uploads it under the first producer's id once the file is an hour old."""
    spill_dir = tmp_path / "spill"
    collector.refuse = refuse_seq(1)
    first = make(collector.url, spill_dir, batch_events=3)
    first.start()
    for i in range(3):
        first.capture(event(i))
    eventually(lambda: first.status()["held"] == 1)
    eventually(lambda: uploaded(collector, first.id) == [0, 2])
    first.shutdown(1.0)
    assert not any("close" in b for b in collector.batches)
    [held] = held_paths(spill_dir)
    assert held_seqs(held) == [1]
    collector.refuse = None
    age(held)
    second = make(collector.url, spill_dir)
    second.start()
    try:
        eventually(lambda: uploaded(collector, first.id) == [0, 1, 2])
        late = [
            b for b in collector.batches if b["_status"] == 202 and [e["seq"] for e in b["events"]] == [1]
        ]
        assert late[0]["producer"]["id"] == first.id and late[0]["batch"]["priority"] == "spill"
        eventually(lambda: list(spill_dir.iterdir()) == [])
    finally:
        second.stop()


ADOPTER = textwrap.dedent(
    """
    import os, signal, sys, time
    from memvoy import _config, _producer, _spill
    if sys.argv[1] == "kill_before_compact":  # SIGKILL where the round would be written back
        _producer.Producer._compact = lambda self, f: os.kill(os.getpid(), signal.SIGKILL)
    if sys.argv[1] == "kill_in_compact":  # SIGKILL with the new file written, before its rename
        real = os.rename
        def rename(a, b):
            if a.endswith(".spill.tmp"):
                os.kill(os.getpid(), signal.SIGKILL)
            return real(a, b)
        _spill.os.rename = rename
    env = {k: v for k, v in os.environ.items() if k.startswith("MEMVOY_")}
    p = _producer.Producer(_config.resolve(env, {"agent": "support", "flush_ms": 10}), backoff_base_s=0.01)
    p.start()
    end = time.time() + 20
    while time.time() < end and not (p._held and not p._held_round and p._held_due > 0):
        time.sleep(0.01)
    p.shutdown(1.0)
    """
)


def adopt_in_subprocess(collector: Collector, spill_dir: Path, mode: str) -> int:
    env = dict(os.environ, MEMVOY_ENDPOINT=collector.url, MEMVOY_TOKEN=TOKEN, MEMVOY_HMAC_KEY=KEY)
    env["MEMVOY_SPILL_DIR"] = str(spill_dir)
    return subprocess.run([sys.executable, "-c", ADOPTER, mode], env=env, timeout=60).returncode


def test_a_kill_mid_round_leaves_the_held_file_as_it_was(collector, tmp_path):
    """Review of memvoy#79 @ 18249ab F1a/F1b: nothing is appended to a held file during a round, so a
    SIGKILL before the round is written back changes nothing (no copies, however often), and one
    inside the rewrite leaves only a stale tmp file, which does not stop later rewrites."""
    spill_dir = tmp_path / "spill"
    collector.refuse = refuse_seq(1, 3)
    first = make(collector.url, spill_dir, batch_events=5)
    first.start()
    for i in range(5):
        first.capture(event(i))
    eventually(lambda: first.status()["held"] == 2)
    first.shutdown(1.0)
    [held] = held_paths(spill_dir)
    assert held_seqs(held) == [1, 3]
    for _ in range(4):
        age(held)
        assert adopt_in_subprocess(collector, spill_dir, "kill_before_compact") == -signal.SIGKILL
        assert held_paths(spill_dir) == [held] and held_seqs(held) == [1, 3]
        tmps = [f for f in spill_dir.iterdir() if f.name.endswith(".tmp")]
        assert len(tmps) <= 1  # the next version the killed round wrote; the next adopter removes it
    age(held)
    assert adopt_in_subprocess(collector, spill_dir, "kill_in_compact") == -signal.SIGKILL
    assert held_seqs(held) == [1, 3] and [f for f in spill_dir.iterdir() if f.name.endswith(".tmp")]
    collector.refuse = refuse_seq(3)  # a stale tmp file does not block the next rewrite
    age(held)
    assert adopt_in_subprocess(collector, spill_dir, "normal") == 0
    assert held_paths(spill_dir) == [held] and held_seqs(held) == [3]
    collector.refuse = None
    age(held)
    assert adopt_in_subprocess(collector, spill_dir, "normal") == 0
    assert held_paths(spill_dir) == [] and set(uploaded(collector, first.id)) == set(range(5))


def test_a_held_file_with_copies_sends_and_keeps_one_per_seq(collector, tmp_path):
    """A held file left with two copies of an event (an older crash): its round sends the event once
    and rewrites the file with one copy."""
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    header = {"v": 1, "destination": donor._destination(), "producer": dict(donor._header(), id=ORPHAN_ID)}
    body = frame_of(range(1, 2)) + frame_of(range(1, 3)) + frame_of(range(2, 3))
    held = write_orphan(spill_dir, json.dumps(header).encode() + b"\n", body, name=ORPHAN_ID + ".held.X")
    age(held)
    collector.refuse = refuse_seq(1, 2)
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: p._held and not p._held_round and p._held_due > 0)
        sent = [e["seq"] for b in collector.batches for e in b["events"]]
        assert sorted(sent) == [1, 2] and held_seqs(held) == [1, 2] and p.status()["held"] == 2
    finally:
        p.stop()


def held_file(spill_dir: Path, tmp_path: Path, frames: list[bytes], name: str = "X") -> Path:
    donor = make("http://127.0.0.1:9", tmp_path / "unused")
    header = {"v": 1, "destination": donor._destination(), "producer": dict(donor._header(), id=ORPHAN_ID)}
    return write_orphan(
        spill_dir, json.dumps(header).encode() + b"\n", b"".join(frames), ORPHAN_ID + ".held." + name
    )


def test_rewrite_keeps_one_copy_per_seq_and_skips_what_was_settled(tmp_path):
    spill_dir = tmp_path / "spill"
    path = held_file(spill_dir, tmp_path, [frame_of(range(0, 2)), frame_of(range(1, 3)), frame_of([0, 2, 3])])
    f = _spill.SpillFile.adopt(str(path))
    assert f is not None
    try:
        first = f.read(1)
        assert first is not None and [s for s, _ in first.events] == [0, 1]
        f.seen.add(0)  # delivered in the round
        f.keep(zstandard.ZstdCompressor(), [seq_event(1)])  # refused again
        f.keep(zstandard.ZstdCompressor(), [seq_event(1)])  # (a resent piece refused again: one copy)
        f.seen.add(1)
        f.advance(first.end)
        assert held_seqs(path) == [0, 0, 1, 1, 2, 2, 3]  # untouched until the round ends
        f.finish_rewrite(str(spill_dir), zstandard.ZstdCompressor())
        assert held_seqs(path) == [1, 2, 3]  # 0 delivered (its later copy too); one copy of 1, 2, 3
        assert f.offset == f.header_len and f.count == 3 and f.size == path.stat().st_size
        assert [p.name for p in spill_dir.iterdir()] == [path.name]  # no tmp left
    finally:
        f.close(unlink=False)


def test_seqset_ranges():
    s = _spill.SeqSet()
    for x in [5, 3, 4, 10, 1, 2, 9, 4]:
        s.add(x)
    assert len(s) == 7 and s._lo == [1, 9] and s._hi == [5, 10]
    assert all(x in s for x in [1, 2, 3, 4, 5, 9, 10]) and not any(x in s for x in [0, 6, 8, 11, "1"])


def big_held_file(spill_dir: Path, tmp_path: Path, n: int) -> Path:
    c = zstandard.ZstdCompressor()
    frames = [
        _spill.encode_frame(c, [seq_event(s) for s in range(i, min(n, i + 50))], n, [])
        for i in range(0, n, 50)
    ]
    return held_file(spill_dir, tmp_path, frames, "BIG")


def test_a_large_held_file_is_rewritten_in_flat_memory(tmp_path):
    """Review of memvoy#79 @ 8d27750: 200k held events, all refused again, rewritten frame by frame:
    memory does not grow with the file (it was ~900 MB when the rewrite built it in memory)."""
    import tracemalloc

    spill_dir = tmp_path / "spill"
    path = big_held_file(spill_dir, tmp_path, 200_000)
    f = _spill.SpillFile.adopt(str(path))
    assert f is not None
    c = zstandard.ZstdCompressor()
    try:
        assert f.unique_events(1 << 20) is None  # too large to count at adoption
        tracemalloc.start()
        while (chunk := f.read(1)) is not None:
            f.keep(c, chunk.events)
            f.seen.update(s for s, _ in chunk.events)
            f.advance(chunk.end)
        f.finish_rewrite(str(spill_dir), c)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert peak < 8 * 1024 * 1024, peak
        assert f.count == 200_000 and f.unique_events(1 << 30) == 200_000
    finally:
        f.close(unlink=False)


def test_exit_does_not_wait_for_a_large_unfinished_round(collector, tmp_path, monkeypatch):
    """Review: a large held file whose round is in progress at exit is left complete (and touched, so
    the next process waits an hour) instead of being rewritten inside the exit budget."""
    monkeypatch.setattr(_producer, "EXIT_REWRITE_BYTES", 4096)  # "large": more than this left to read
    spill_dir = tmp_path / "spill"
    path = big_held_file(spill_dir, tmp_path, 50_000)
    age(path)
    inode = path.stat().st_ino
    collector.refuse = lambda b: (400, {}, b'{"error":"agent_not_allowed"}') if b["events"] else None
    p = make(collector.url, spill_dir)
    p.start()
    eventually(lambda: bool(p._held) and next(iter(p._held.values())).next is not None)
    t0 = time.monotonic()
    p.shutdown(1.0)
    assert time.monotonic() - t0 < 2.0
    assert [f.name for f in spill_dir.iterdir()] == [path.name]  # complete, no tmp left
    assert path.stat().st_ino == inode  # not rewritten
    assert time.time() - path.stat().st_mtime < 60  # touched: not due for another hour
    f = _spill.SpillFile.adopt(str(path))
    assert f is not None and f.unique_events(1 << 30) == 50_000
    f.close(unlink=False)


@pytest.mark.parametrize("failure", [(503, {"Retry-After": "0"}, b""), "disconnect"], ids=["503", "network"])
def test_a_held_event_whose_retry_fails_retryably_is_sent_again(collector, tmp_path, failure):
    """Review BLOCKER (s12): a held event's round send failing retryably (503, a dropped connection)
    must be read and sent again, not skipped as a copy: it arrives exactly once, then the file goes."""
    spill_dir = tmp_path / "spill"
    path = held_file(spill_dir, tmp_path, [frame_of(range(7, 8))])
    age(path)
    collector.script.append(failure)
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: uploaded(collector, ORPHAN_ID) == [7])
        eventually(lambda: not path.exists() and p._held == {})
        assert uploaded(collector, ORPHAN_ID) == [7] and p.status()["held"] == 0 and p.flush(1.0) is True
    finally:
        p.stop()


def test_an_adopted_held_file_does_not_fail_this_process_flush(collector, tmp_path):
    """Review F1c: a dead process's held file (still refused) is shown in status() but does not make
    flush() of this process's own, delivered events report failure."""
    spill_dir = tmp_path / "spill"
    collector.refuse = refuse_seq(1)
    first = make(collector.url, spill_dir, batch_events=3)
    first.start()
    for i in range(3):
        first.capture(event(i))
    eventually(lambda: first.status()["held"] == 1)
    first.shutdown(1.0)
    [held] = held_paths(spill_dir)
    age(held)
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: bool(p._held))
        assert p.status()["held"] == 1  # counted at adoption
        eventually(lambda: not p._held_round and p._held_due > 0)
        assert p.status()["held"] == 1 and p._held_target(p.id) is None
        p.capture(event(99))
        assert p.flush(2.0) is True
    finally:
        p.stop()


def test_short_lived_processes_do_not_multiply_held_files(collector, tmp_path):
    """Review of memvoy#79 @ 008cb01 F1: hook-like processes (a second each) must neither replay a
    held file at once nor copy it. A young held file is left alone; an hour-old one is retried in a
    round, refused events move to its end, and it is compacted: still one file, no duplicates."""
    spill_dir = tmp_path / "spill"
    collector.refuse = refuse_seq(*range(0, 60, 2))  # every even seq, always
    first = make(collector.url, spill_dir, batch_events=60, flush_ms=200)
    first.start()
    for i in range(60):
        first.capture(event(i))
    eventually(lambda: len(uploaded(collector, first.id)) + first.status()["held"] == 60)
    first.shutdown(1.0)
    [held] = held_paths(spill_dir)
    kept = held_seqs(held)
    assert set(range(0, 60, 2)) <= set(kept) and len(kept) == len(set(kept))
    for _ in range(3):  # young file: not touched
        posts = len(collector.batches)
        p = make(collector.url, spill_dir)
        p.start()
        p.replay_orphans(0.5)
        p.shutdown(0.5)
        assert len(collector.batches) == posts and held_paths(spill_dir) == [held]
    for _ in range(3):  # an hour old each time: one round each, still refused
        age(held)
        p = make(collector.url, spill_dir)
        p.start()
        eventually(lambda p=p: p._held and not p._held_round and p._held_due > 0.0)
        p.shutdown(0.5)
        [held] = held_paths(spill_dir)
        now = held_seqs(held)  # moved to the end and compacted: no copies; good ones held whole go out
        assert len(now) == len(set(now)) and set(range(0, 60, 2)) <= set(now) <= set(kept)
        assert set(now) | set(uploaded(collector, first.id)) == set(range(60))
    collector.refuse = None
    age(held)
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: set(kept) <= set(uploaded(collector, first.id)))
        eventually(lambda: held_paths(spill_dir) == [])
    finally:
        p.stop()


@pytest.mark.parametrize("events", [range(0, 10), range(0)], ids=["event_frame", "drops_only_frame"])
def test_orphan_drops_past_the_range_cap_are_all_reported(collector, tmp_path, events):
    """Review #48 round 3 (board d94d96ed): a dead producer's 2500 disjoint drop ranges go out at most
    1000 per batch (schema maxItems); the ranges past 1000 wait for a later batch instead of being lost."""
    spill_dir = tmp_path / "spill"
    donor = make(collector.url, tmp_path / "unused")
    ranges = [[s, s] for s in range(10, 5010, 2)]  # 2500 disjoint ranges
    frame = _spill.encode_frame(zstandard.ZstdCompressor(), [seq_event(s) for s in events], 5010, ranges)
    path = own_orphan(spill_dir, donor, [frame])
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: not path.exists())
        mine = [b for b in collector.batches if b["producer"]["id"] == ORPHAN_ID]
        for b in mine:
            assert b["_status"] == 202
            body = {k: v for k, v in b.items() if k != "_status"}
            body["producer"] = dict(b["producer"], id="01JZZZZZZZZZZZZZZZZZZZZZZZ")  # ORPHAN_ID is no ULID
            BATCH.validate(body)
        assert dropped_seqs(mine) == set(range(10, 5010, 2))
        assert uploaded(collector, ORPHAN_ID) == list(events)
    finally:
        p.stop()


def test_spill_replays_while_live_traffic_continues(collector, tmp_path):
    """Replay shares the line with steady live traffic: 500 spilled events at the 200 events/s cap
    take about 2.5 s even though no flush ever finds the live queue empty."""
    p = make(collector.url, tmp_path / "spill", flush_ms=50)
    for i in range(500):
        p.capture(event(i))
    while events := p._take():
        p._spill_batch(_producer._Batch(events))
    stop = threading.Event()

    def live() -> None:
        i = 500
        while not stop.is_set():
            p.capture(event(i))
            i += 1
            stop.wait(0.02)  # about 50 events/s

    t = threading.Thread(target=live)
    t.start()
    p.start()
    try:
        eventually(lambda: set(range(500)) <= set(uploaded(collector, p.id)), 6.0)
        assert any(s >= 500 for s in uploaded(collector, p.id))
    finally:
        stop.set()
        t.join()
        p.stop()


def test_spill_file_and_frames_are_synced_to_disk(tmp_path, monkeypatch):
    synced: list[str] = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(_spill, "_datasync", lambda fd: synced.append("data"))
    spill = _spill.SpillFile.create(str(tmp_path / "spill"), {"id": ORPHAN_ID}, "dest")
    assert synced == ["fsync", "fsync"]  # the file before its rename, the directory after it
    spill.append(frame_of(range(3)), 1 << 20, str(tmp_path / "spill"))
    assert synced[-1] == "data"
    spill.close(unlink=True)


def test_frame_roundtrip():
    events = [(4, b'{"seq":4,"kind":"run.start"}'), (5, b'{"seq":5,"kind":"run.end"}')]
    frame = _spill.encode_frame(zstandard.ZstdCompressor(), events, 9, [[1, 3]])
    assert _spill._decode_frame(frame[4:]) == (events, 9, [[1, 3]])
    with pytest.raises(SpillCorruptError):
        _spill._decode_frame(b"garbage")


def test_deferred_text_never_reaches_a_spill_file(collector, tmp_path):
    """#45 x #46: text hashed on the sender is finished before any spill decision, so an outage
    writes only hashes and fingerprints to disk, never the text."""
    canary = "Canary sentence 7f3a9c that must never be written to disk."
    collector.script.append((503, {"Retry-After": "2"}, b""))  # no replay (reset) before the read below
    spill_dir = tmp_path / "spill"
    p = make(collector.url, spill_dir)
    for i in range(5):
        jobs = _events.TextJobs(p._settings.hasher)
        out: dict[str, object] = {}
        jobs.add(f"{canary} Copy {i}.", out)
        e = dict(event(i), inputs=[out])
        p.capture(e, jobs, jobs.size)
    p.start()
    try:
        eventually(lambda: p._spill is not None and p._spill.spilled_bytes > 0)
        raw = (spill_dir / (p.id + ".spill")).read_bytes()
        _, spilled = frames(spill_dir / (p.id + ".spill"))
        assert canary.encode() not in raw and "7f3a9c" not in json.dumps(spilled)
        inputs = [e["inputs"][0] for f in spilled for e in f["events"]]
        assert inputs and all(i["content_hash"].startswith("k") and i["fps"] for i in inputs)
        collector.wait_for(lambda bs: sum(len(b["events"]) for b in bs if b["_status"] == 202) == 5, 10.0)
        assert "7f3a9c" not in json.dumps(collector.batches)
    finally:
        p.stop()


def closed_port_url() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def leave_orphan(spill_dir: Path, n: int) -> str:
    """A producer that could not send and stopped: its spill file is left as an orphan."""
    dead = make(closed_port_url(), spill_dir)
    dead.start()
    for i in range(n):
        dead.capture(event(i))
    dead.shutdown(0.0)
    return dead.id


def test_replay_orphans_rescans_at_once_and_says_when_none_is_left(collector, tmp_path):
    """memvoy-hook flush (#31 part c): an orphan left after the start-up scan is replayed now."""
    spill_dir = tmp_path / "spill"
    p = make(collector.url, spill_dir)
    p.start()
    try:
        eventually(lambda: p._scans >= 1)  # the start-up scan found nothing; the next is 300 s away
        old_ids = [leave_orphan(spill_dir, 3) for _ in range(3)]
        assert len(list(spill_dir.glob("*.spill"))) == 3
        began = time.monotonic()
        assert p.replay_orphans(10.0) is True
        assert list(spill_dir.glob("*.spill")) == []  # every orphan, not just the first one found
        assert time.monotonic() - began < 5
        for old_id in old_ids:
            mine = [b for b in collector.batches if b["producer"]["id"] == old_id and b["_status"] == 202]
            assert sorted(e["seq"] for b in mine for e in b["events"]) == [0, 1, 2]
        assert p.replay_orphans(10.0) is True  # nothing left: a fresh scan says so
    finally:
        p.stop()


def test_replay_orphans_gives_up_at_its_timeout(tmp_path):
    spill_dir = tmp_path / "spill"
    leave_orphan(spill_dir, 3)
    p = make(closed_port_url(), spill_dir)
    p.start()
    try:
        began = time.monotonic()
        assert p.replay_orphans(0.5) is False
        assert time.monotonic() - began < 2
    finally:
        p.stop()
    assert list(spill_dir.glob("*.spill"))  # still there for the next process
