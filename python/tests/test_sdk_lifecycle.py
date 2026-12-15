"""Fork, exit, SIGTERM, flush and freeze (issue #26, design 9.8 "Fork/Exit/Serverless", 9.11)."""

from __future__ import annotations

import fcntl
import os
import random
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest
from test_sdk_sender import BATCH, KEY, TOKEN, Collector, DripServer, eventually
from test_sdk_spill import frames

import memvoy
from memvoy import _config, _producer

OUTAGE = (503, {"Retry-After": "0"}, b"")
QUIET = {"flush_ms": 60_000}  # events stay queued until flush, shutdown or a full batch


@pytest.fixture
def collector():
    c = Collector()
    yield c
    c.server.shutdown()


def make(url: str, spill_dir: Path, clock=time.time, **extra: object) -> _producer.Producer:
    env = {"MEMVOY_ENDPOINT": url, "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}
    env["MEMVOY_SPILL_DIR"] = str(spill_dir)
    s = _config.resolve(env, dict({"agent": "support", "flush_ms": 10}, **extra))
    return _producer.Producer(s, clock=clock, rng=random.Random(9), backoff_base_s=0.01, heartbeat_s=60.0)


def event(i: int) -> dict[str, object]:
    return {"kind": "run.start", "ts": "2026-12-12T15:02:11.204113Z", "agent": "support",
            "run": {"ref": f"run-{i}", "link_source": "explicit"}, "framework": "none"}  # fmt: skip


def closes(batches: list[dict]) -> list[int]:
    return [b["close"]["final_seq"] for b in batches if "close" in b]


def spilled_seqs(spill_dir: Path) -> list[int]:
    return sorted(e["seq"] for f in spill_dir.glob("*.spill") for fr in frames(f)[1] for e in fr["events"])


def test_shutdown_sends_the_queue_then_close(collector, tmp_path):
    p = make(collector.url, tmp_path, **QUIET)
    p.start()
    for i in range(5):
        p.capture(event(i))
    p.shutdown(2.0)
    assert collector.accepted_seqs() == [0, 1, 2, 3, 4]
    last = collector.batches[-1]
    assert last["close"] == {"final_seq": 4} and last["events"] == [] and last["_status"] == 202
    for b in collector.batches:
        b.pop("_status")
        BATCH.validate(b)
    p.capture(event(5))  # capture is off: no seq is taken, close(4) stays true
    assert p.status()["queued"] == 0 and p._next_seq == 5
    p.shutdown()  # idempotent
    assert len(collector.batches) == 2 and not list(tmp_path.glob("*.spill"))


def test_close_counts_reported_drops_as_sent(collector, tmp_path):
    p = make(collector.url, tmp_path, queue_events=2, **QUIET)
    p.start()
    for i in range(4):
        p.capture(event(i))
    p.shutdown(2.0)
    assert collector.accepted_seqs() == [0, 1] and collector.batches[0]["batch"]["dropped"] == [[2, 3]]
    assert closes(collector.batches) == [3] and collector.batches[-1]["_status"] == 202


def test_outage_at_exit_spills_within_budget_and_sends_no_close(collector, tmp_path):
    collector.script.extend([OUTAGE] * 50)
    p = make(collector.url, tmp_path, batch_events=2, **QUIET)
    p.start()
    for i in range(7):
        p.capture(event(i))
    t0 = time.monotonic()
    p.shutdown(0.3)
    assert time.monotonic() - t0 < 0.3 + 1.0
    assert closes(collector.batches) == [] and collector.accepted_seqs() == []
    assert spilled_seqs(tmp_path) == list(range(7)) and p.status()["dropped"] == 0
    assert p.flush(0) is False  # spilled is not accepted
    (path,) = tmp_path.glob("*.spill")
    with open(path, "rb") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)  # unlocked: the next process adopts it


def test_zero_budget_spills_without_sending(collector, tmp_path):
    p = make(collector.url, tmp_path, shutdown_ms=0, **QUIET)
    p.start()
    for i in range(3):
        p.capture(event(i))
    p.shutdown()
    assert collector.batches == [] and spilled_seqs(tmp_path) == [0, 1, 2]


def test_shutdown_cuts_a_request_that_began_before_it(tmp_path):
    """The request in flight has its own 5 s deadline; shutdown ends it when the exit budget ends."""
    drip = DripServer()
    try:
        p = make(drip.url, tmp_path)
        p.start()
        p.capture(event(0))
        eventually(lambda: p.status()["in_flight"] == 1)
        for i in range(1, 4):
            p.capture(event(i))
        t0 = time.monotonic()
        p.shutdown(0.3)
        assert time.monotonic() - t0 < 0.3 + 1.0
        assert spilled_seqs(tmp_path) == [0, 1, 2, 3] and p.status()["dropped"] == 0
    finally:
        drip.close()


def test_flush_sends_now_and_reports_acceptance(collector, tmp_path):
    p = make(collector.url, tmp_path, batch_events=2, **QUIET)
    p.start()
    try:
        for i in range(5):
            p.capture(event(i))
        t0 = time.monotonic()
        assert p.flush(5.0) is True
        assert time.monotonic() - t0 < 2.0  # three batches, none waited for flush_ms
        assert collector.accepted_seqs() == [0, 1, 2, 3, 4]
        assert p.flush(0.0) is True  # nothing new
        collector.script.extend([OUTAGE] * 50)
        p.capture(event(5))
        assert p.flush(0.3) is False  # in the spill file, not accepted
    finally:
        p.stop()


def test_public_flush_and_shutdown_without_a_producer(monkeypatch):
    monkeypatch.setattr(_producer, "_producer", None)
    assert memvoy.flush() is True
    memvoy.shutdown()


def test_frozen_process_reconnects_and_sends_a_heartbeat_at_once(collector, tmp_path):
    now = [1_000_000.0]
    p = make(collector.url, tmp_path, clock=lambda: now[0])
    p.start()
    try:
        p.capture(event(0))
        collector.wait_for(lambda bs: len(bs) == 1)
        now[0] += 29.0  # one long step, not a freeze
        time.sleep(0.1)
        assert len(collector.batches) == 1
        now[0] += 120.0  # thawed: heartbeat (60 s here) is not due by the monotonic clock
        collector.wait_for(lambda bs: len(bs) == 2, timeout=2.0)
        assert collector.batches[1]["events"] == [] and collector.peers[1] != collector.peers[0]
    finally:
        p.stop()


PRELUDE = textwrap.dedent(
    """
    import json, os, sys, time
    from memvoy import _config, _producer

    def capture(i):
        _producer.get(_config.current()).capture(
            {"kind": "run.start", "ts": "2026-12-12T15:02:11.204113Z", "agent": "support",
             "run": {"ref": "run-%d" % i, "link_source": "explicit"}, "framework": "none"})
    """
)


def run_script(collector: Collector, tmp_path: Path, body: str, **env: str) -> subprocess.CompletedProcess:
    full = dict(os.environ, MEMVOY_ENDPOINT=collector.url, MEMVOY_TOKEN=TOKEN, MEMVOY_HMAC_KEY=KEY)
    full.update(MEMVOY_SPILL_DIR=str(tmp_path), MEMVOY_AGENT="support", MEMVOY_FLUSH_MS="60000")
    full.update(env)
    return subprocess.run(
        [sys.executable, "-c", PRELUDE + textwrap.dedent(body)],
        env=full, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


def by_producer(collector: Collector) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for b in collector.batches:
        assert b["_status"] == 202
        out.setdefault(b["producer"]["id"], []).append(b)
    return out


def refs(batches: list[dict]) -> list[str]:
    return sorted(e["run"]["ref"] for b in batches for e in b["events"])


def test_exit_flushes_queue_and_closes(collector, tmp_path):
    proc = run_script(collector, tmp_path, "for i in range(4): capture(i)\n")
    assert proc.returncode == 0, proc.stderr
    (batches,) = by_producer(collector).values()
    assert refs(batches) == ["run-0", "run-1", "run-2", "run-3"] and closes(batches) == [3]


def test_fork_child_gets_its_own_producer_and_parent_keeps_its_events(collector, tmp_path):
    """gunicorn-style prefork: the parent has queued events at fork; workers leave with sys.exit."""
    body = """
    for i in range(5):
        capture(i)
    parent = _producer.current().id
    for w in range(2):
        if os.fork() == 0:
            for i in range(3):
                capture(100 * (w + 1) + i)
            sys.exit(0)
        os.wait()
    print(parent)
    """
    proc = run_script(collector, tmp_path, body)
    assert proc.returncode == 0, proc.stderr
    parent = proc.stdout.strip()
    groups = by_producer(collector)
    assert len(groups) == 3 and parent in groups
    assert refs(groups.pop(parent)) == [f"run-{i}" for i in range(5)]  # sent once, by the parent
    assert sorted(refs(g)[0] for g in groups.values()) == ["run-100", "run-200"]
    for g in groups.values():
        assert sorted(e["seq"] for b in g for e in b["events"]) == [0, 1, 2] and closes(g) == [2]


def test_fork_child_keeps_the_parents_spill_lock(collector, tmp_path):
    """The child closes the inherited spill fd without LOCK_UN: the parent's file stays locked."""
    collector.script.extend([OUTAGE] * 50)
    body = """
    import fcntl
    capture(0)
    p = _producer.current()
    p.flush(0)
    while not p.status()["spill_bytes"]:
        p._wake.set(); time.sleep(0.01)
    if os.fork() == 0:
        capture(1)
        os._exit(0)
    os.wait()
    with open(p._spill.path, "rb") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print("unlocked", flush=True)
        except BlockingIOError:
            print("locked", flush=True)
    os._exit(0)
    """
    proc = run_script(collector, tmp_path, body, MEMVOY_FLUSH_MS="10")
    assert proc.stdout.strip() == "locked", proc.stderr


@pytest.mark.parametrize("leave", ["sys.exit(0)", "os._exit(0)"])
def test_fork_while_the_parent_sender_waits_for_a_reply_body(collector, tmp_path, leave):
    """Review #48-1: the parent's sender holds the reply's buffered-reader lock at the fork. The child
    must not touch it (close or finalize), or it hangs for good."""
    collector.body_delays.append(1.5)
    body = f"""
    capture(0)
    time.sleep(0.5)  # the parent's sender is inside resp.read(), waiting for the body
    if os.fork() == 0:
        capture(1)
        _producer.current().flush(5)
        import gc; gc.collect()
        {leave}
    os.wait()
    """
    proc = run_script(collector, tmp_path, body, MEMVOY_FLUSH_MS="10")
    assert proc.returncode == 0, proc.stderr
    groups = by_producer(collector)
    assert sorted(r for g in groups.values() for r in refs(g)) == ["run-0", "run-1"] and len(groups) == 2


def test_prefork_pool_workers_flush_at_exit(collector, tmp_path):
    """Celery-style prefork (multiprocessing fork pool, one task per worker, the parent busy sending
    meanwhile): every event is sent once, under its own process's producer. Workers end with os._exit,
    after the pool's exit functions but without atexit."""
    body = """
    import multiprocessing as mp, threading

    def work(i):
        capture(100 + i)
        return os.getpid()

    def busy():
        for i in range(1, 300):
            capture(i)
            time.sleep(0.001)

    capture(0)
    parent = _producer.current().id
    t = threading.Thread(target=busy)
    t.start()
    pool = mp.get_context("fork").Pool(2, maxtasksperchild=1)
    pool.map(work, range(8), chunksize=1)
    pool.close()
    pool.join()
    t.join()
    print(parent)
    """
    proc = run_script(collector, tmp_path, body, MEMVOY_FLUSH_MS="10", MEMVOY_SHUTDOWN_MS="3000")
    assert proc.returncode == 0, proc.stderr
    groups = by_producer(collector)
    parent = groups.pop(proc.stdout.strip())
    assert refs(parent) == sorted(f"run-{i}" for i in range(300)) and closes(parent) == [299]
    spilled = sorted(
        e["run"]["ref"] for f in tmp_path.glob("*.spill") for fr in frames(f)[1] for e in fr["events"]
    )
    sent = [r for g in groups.values() for r in refs(g)]
    assert sorted(sent + spilled) == sorted(f"run-{100 + i}" for i in range(8)), proc.stderr
    assert spilled == [], proc.stderr  # with a 3 s exit budget, a loaded box still delivers
    for g in groups.values():
        n = sum(len(b["events"]) for b in g)
        assert closes(g) == [n - 1]


@pytest.mark.parametrize("previous", ["default", "python"])
def test_sigterm_option_flushes_then_runs_the_previous_handler(collector, tmp_path, previous):
    """Before the default action: shutdown (close sent). Before a Python handler, which may shut down
    gracefully and keep serving: flush only, capture stays on, atexit closes."""
    body = """
    import signal
    got = []
    if sys.argv[1] == "python":
        signal.signal(signal.SIGTERM, lambda *a: got.append(1))
    for i in range(3):
        capture(i)
    print("ready", flush=True)
    while not got:
        time.sleep(0.01)
    print("previous", flush=True)
    capture(3)
    """
    body = body.replace(
        'print(len(_mv_batches()) if False else "previous", flush=True)', 'print("previous", flush=True)'
    )
    full = dict(os.environ, MEMVOY_ENDPOINT=collector.url, MEMVOY_TOKEN=TOKEN, MEMVOY_HMAC_KEY=KEY)
    full.update(MEMVOY_SPILL_DIR=str(tmp_path), MEMVOY_AGENT="support", MEMVOY_FLUSH_MS="60000")
    full["MEMVOY_HANDLE_SIGTERM"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-c", PRELUDE + textwrap.dedent(body), previous],
        env=full, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    assert proc.stdout is not None
    assert proc.stdout.readline().strip() == "ready"
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=30)
    (batches,) = by_producer(collector).values()
    if previous == "python":
        assert out.strip() == "previous" and proc.returncode == 0
        assert refs(batches) == ["run-0", "run-1", "run-2", "run-3"] and closes(batches) == [3]
        assert "close" not in batches[0]  # the flush at SIGTERM, before run-3
    else:
        assert proc.returncode == -signal.SIGTERM
        assert refs(batches) == ["run-0", "run-1", "run-2"] and closes(batches) == [2]


def test_sigterm_inside_capture_skips_the_flush_and_chains_at_once(collector, tmp_path):
    """Review #48-2: the signal lands while this thread holds the queue lock; a flush would wait for
    it until its timeout. The handler gives up on the flush and runs the default action at once."""
    body = """
    import signal
    capture(0)
    p = _producer.current()
    with p._lock:
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(20)  # the handler runs during this sleep
    """
    t0 = time.monotonic()
    proc = run_script(collector, tmp_path, body, MEMVOY_HANDLE_SIGTERM="1", MEMVOY_SHUTDOWN_MS="5000")
    assert proc.returncode == -signal.SIGTERM, proc.stderr
    assert time.monotonic() - t0 < 3.0  # a flush waiting for the lock would take 5 s + grace


def test_fork_from_a_signal_handler_inside_capture_does_not_hang(collector, tmp_path):
    """Review #48-4: the fork hook waits a bounded time for a lock this very thread holds."""
    body = """
    import signal
    def fork_now(*a):
        if os.fork() == 0:
            os._exit(0)
        os.wait()
    signal.signal(signal.SIGUSR1, fork_now)
    capture(0)
    with _producer.current()._lock:
        os.kill(os.getpid(), signal.SIGUSR1)
        time.sleep(0.01)
    capture(1)
    """
    proc = run_script(collector, tmp_path, body)
    assert proc.returncode == 0, proc.stderr
    (batches,) = by_producer(collector).values()
    assert refs(batches) == ["run-0", "run-1"] and closes(batches) == [1]


def test_sender_path_imports_nothing_lazily():
    """A module first imported on the sender thread can be mid-import at a fork: the child would then
    hang on that module's import lock. socket.getaddrinfo imports encodings.idna on first use."""
    code = "import sys; import memvoy._producer; print('encodings.idna' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "True"


def test_deferred_events_past_the_exit_budget_are_dropped_exactly(collector, tmp_path):
    """Review #48 merge note: past the deadline, deferred text is not hashed (exit time stays bounded);
    those seqs become an exact gap, recorded with the spilled events."""
    finished: list[int] = []

    def slow(ev: dict[str, object]) -> None:
        finished.append(1)
        time.sleep(0.2)

    p = make(collector.url, tmp_path, shutdown_ms=0, **QUIET)
    p.start()
    for i in range(6):
        p.capture(event(i), slow, 10_000) if i % 2 else p.capture(event(i))
    t0 = time.monotonic()
    p.shutdown()
    assert time.monotonic() - t0 < 1.0 and finished == [] and collector.batches == []
    assert spilled_seqs(tmp_path) == [0, 2, 4] and p.status()["dropped"] == 3
    (path,) = tmp_path.glob("*.spill")
    assert frames(path)[1][-1]["dropped"] == [[1, 1], [3, 3], [5, 5]]


def test_drops_at_exit_reach_disk_and_the_next_process_reports_them(collector, tmp_path):
    """Review #48 re-review 1: a queue tail of deferred events dropped past the deadline leaves no event
    frame; a drops-only frame keeps the exact seqs, and the next process reports them under the old id."""
    p = make(collector.url, tmp_path, shutdown_ms=0, **QUIET)
    p.start()
    for i in range(4):
        p.capture(event(i)) if i == 0 else p.capture(event(i), lambda ev: None, 10_000)
    p.shutdown()
    assert collector.batches == [] and spilled_seqs(tmp_path) == [0]
    (path,) = tmp_path.glob("*.spill")
    assert frames(path)[1][-1] == {**frames(path)[1][-1], "events": [], "dropped": [[1, 3]]}
    q = make(collector.url, tmp_path)
    q.start()
    try:
        collector.wait_for(lambda bs: any(b["batch"]["dropped"] for b in bs))
        eventually(lambda: not path.exists())
        mine = [b for b in collector.batches if b["producer"]["id"] == p.id]
        assert [e["seq"] for b in mine for e in b["events"]] == [0]
        assert mine[-1]["batch"]["dropped"] == [[1, 3]] and mine[-1]["batch"]["highest_seq_assigned"] == 3
        for b in mine:
            assert b.pop("_status") == 202
            BATCH.validate(b)
    finally:
        q.stop()


def test_fork_while_another_thread_holds_the_create_lock(collector, tmp_path):
    """Review #48 re-review 2: the fork hook gave up waiting for that lock; the child must not inherit
    it held by a thread it does not have."""
    body = """
    import threading
    capture(0)
    held = threading.Event()
    def hold():
        with _producer._create_lock:
            held.set()
            time.sleep(2.5)
    threading.Thread(target=hold).start()
    held.wait()
    _producer._producer = None  # the child's first capture needs the lock
    if os.fork() == 0:
        capture(1)
        sys.exit(0)
    os.wait()
    """
    proc = run_script(collector, tmp_path, body)
    assert proc.returncode == 0, proc.stderr
    assert sorted(r for g in by_producer(collector).values() for r in refs(g)) == ["run-1"]


def test_casefold_table_loads_on_the_caller_thread(collector, tmp_path, monkeypatch):
    """Review #48 re-review 3: without native Unicode 15 casefold, loading the vendored table imports
    modules lazily; that must not happen on the sender thread (fork hazard, as encodings.idna)."""
    from memvoy import _text

    monkeypatch.setattr(_text, "NATIVE_CASEFOLD", False)
    monkeypatch.setattr(_text, "_casefold_table", None)
    make(collector.url, tmp_path)
    assert _text._casefold_table is not None
