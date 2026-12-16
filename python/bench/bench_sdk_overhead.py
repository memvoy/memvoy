"""P1 benchmark: the SDK's own overhead on the agent (design 2.1 P1, 9.9; DECISIONS 2026-12-15).

    python bench/bench_sdk_overhead.py [--calls N] [--seconds S] [--json]

Calls `memvoy.mem0.Memory.add` and `AsyncMemory.add` over a stubbed Mem0 store (no LLM, no database)
with 8 KB of message text per call. The collector runs in its own process, so its parsing never
competes for the SDK process's GIL. Each phase runs in a fresh process with its own SDK settings.
The exit status is 1 when a check fails. The three checks:

1. Caller-thread time < 1 ms p99, baseline subtracted. This is the caller thread's CPU time per call
   (`time.thread_time_ns`) through the SDK wrapper, minus the same for the unwrapped Mem0 class. The
   "idle" phase keeps the sender asleep while a block of calls is measured (flush interval 60 s,
   batch of 500), so the number is Memvoy's own work on the caller thread. CPU time is not a clean
   measure while another thread wants the GIL: taking the GIL back costs CPU itself, on a loaded box
   up to tens of ms at p99 for any Python code. The check is p99(SDK) - p99(unwrapped), not the p99
   of paired differences: conservative enough at these margins.
2. Sender-caused lock wait <= 5 ms (one switch interval). The wait of one call is its wall time minus
   its caller CPU time: time spent off CPU, waiting for the GIL or a lock. The check is the p99 wait
   in the "busy" phase minus the p99 wait in the "idle" phase. In both, each call comes after a 1 ms
   sleep (an agent resuming after I/O), and its wall time counts from the end of the sleep: the wait
   to get the GIL back from the sender is the main case, and the OS wake latency cancels out between
   the phases. In the busy phase the sender runs at full rate (flush interval 1 ms) with a backlog of
   8 KB events to fingerprint: before each call, unmeasured events top the queue up to 8, so nearly
   every call meets a busy sender (`met_busy_sender` reports the share). No other thread runs, so
   the difference is what the sender causes. The wall-time difference is reported too
   (`sender_wall_ms_p99`, not a check).
3. The sender keeps up with >= 50 events/s of 8 KB text next to a CPU-bound agent thread ("rate"
   phase, default settings). Calls are paced at that rate for a few seconds: they must go out at
   >= 98 % of it, every event must be accepted within 1 s of the last call, and none may be dropped.
   Then a backlog of 500 events is queued at once and must drain at >= 50/s (`capacity_per_s`).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.request
from collections.abc import Awaitable, Callable
from typing import Any

CALLER_P99_MS = 1.0
LOCK_WAIT_MS = 5.0
RATE = 50  # events per second
INPUT_BYTES = 8 * 1024
IDLE_BLOCK = 400  # calls measured while the sender sleeps (under the batch size of 500)
GAP_S = 0.001  # busy phase: pause before each measured call (untimed); the sender takes the GIL
BACKLOG = 8  # busy phase: unmeasured 8 KB events kept queued ahead of each measured call
BUSY_CALLS = 500  # per mode
CAPACITY_EVENTS = 500  # rate phase: a backlog drained next to the CPU-bound agent
KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="
PHASE_ENV = {
    "idle": {"MEMVOY_FLUSH_MS": "60000", "MEMVOY_BATCH_EVENTS": "500"},
    "busy": {"MEMVOY_FLUSH_MS": "1"},
    "rate": {},
}

COLLECTOR = r"""
import http.server, json, sys, threading, zstandard
count = 0
lock = threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        global count
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        batch = json.loads(zstandard.ZstdDecompressor().decompress(raw, max_output_size=1 << 26))
        with lock:
            count += len(batch["events"])
        self.reply(202, b"{}")
    def do_GET(self):
        if self.path.endswith("/v1/capabilities"):
            return self.reply(404, b"{}")  # unknown capabilities: events go unchanged
        with lock:
            self.reply(200, str(count).encode())
    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
print(server.server_address[1], flush=True)
server.serve_forever()
"""

Samples = tuple[list[int], list[int]]  # (caller CPU ns, wall ns) per call


def text(i: int) -> str:
    """About 8 KB of sentences, different per call (so no hash is cached anywhere)."""
    sentence = f"Call {i} notes that the customer prefers green tea in the morning and email on Fridays. "
    return (sentence * (INPUT_BYTES // len(sentence) + 1))[:INPUT_BYTES]


def p99(values: list[int]) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(len(ordered) * 0.99))] / 1e6, 4)  # ns -> ms


class CpuBoundAgent:
    """A thread that never sleeps: the GIL contention of an agent doing pure Python work."""

    def __enter__(self) -> CpuBoundAgent:
        self._stop = False
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()
        return self

    def _spin(self) -> None:
        while not self._stop:
            sum(range(1000))

    def __exit__(self, *exc: object) -> None:
        self._stop = True
        self._thread.join()


Before = Callable[[], "int | None"]  # runs ahead of each call; may return when the call is due (ns)


def measure(
    call: Callable[[int], object], calls: int, start: int = 0, before: Before | None = None
) -> Samples:
    """(caller CPU ns, wall ns) per call. When `before` returns a due time (the end of a pause), the
    wall time counts from then: waiting to get the GIL back after the pause is part of the call."""
    cpu, wall = [], []
    for i in range(start, start + calls):
        due = before() if before is not None else None
        w0, c0 = time.perf_counter_ns(), time.thread_time_ns()
        w0 = min(w0, due) if due is not None else w0
        call(i)
        c1, w1 = time.thread_time_ns(), time.perf_counter_ns()
        cpu.append(c1 - c0)
        wall.append(w1 - w0)
    return cpu, wall


def measure_async(
    call: Callable[[int], Awaitable[object]],
    calls: int,
    start: int = 0,
    before: Before | None = None,
) -> Samples:
    async def main() -> Samples:
        cpu, wall = [], []
        for i in range(start, start + calls):
            due = before() if before is not None else None  # may sleep: blocking, without the GIL
            w0, c0 = time.perf_counter_ns(), time.thread_time_ns()
            w0 = min(w0, due) if due is not None else w0
            await call(i)
            c1, w1 = time.thread_time_ns(), time.perf_counter_ns()
            cpu.append(c1 - c0)
            wall.append(w1 - w0)
        return cpu, wall

    return asyncio.run(main())


def collected(url: str) -> int:
    with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 - the local collector
        return int(resp.read())


def phase(name: str, calls: int, seconds: float) -> dict[str, Any]:
    """One phase, in this (fresh) process; the MEMVOY_* settings are already in the environment."""
    import mem0  # type: ignore[import-untyped]

    from memvoy import _producer
    from memvoy.mem0 import AsyncMemory, Memory

    result = {"results": [{"id": "0f9c2d6e-1b7a-4c3d-9e8f-123456789abc", "memory": "x", "event": "ADD"}]}

    def stub(self: object, messages: object, **kw: object) -> object:
        return result

    async def astub(self: object, messages: object, **kw: object) -> object:
        return result

    mem0.Memory.add, mem0.AsyncMemory.add = stub, astub
    store = types.SimpleNamespace(provider="pgvector", config={"host": "db", "collection_name": "m"})
    config = types.SimpleNamespace(
        llm=types.SimpleNamespace(provider="ollama", config={"model": "m"}),
        embedder=types.SimpleNamespace(provider="ollama", config={"model": "e"}),
        vector_store=store,
    )

    def make(cls: type) -> Any:
        m = cls.__new__(cls)  # Mem0's __init__ builds real clients
        m.config, m.custom_instructions = config, None
        return m

    sync_sdk, sync_raw = make(Memory), make(mem0.Memory)
    async_sdk, async_raw = make(AsyncMemory), make(mem0.AsyncMemory)
    kw = {"user_id": "bench-user", "agent_id": "bench"}

    def sdk(i: int) -> object:
        return sync_sdk.add([{"role": "user", "content": text(i)}], **kw)

    def raw(i: int) -> object:
        return sync_raw.add([{"role": "user", "content": text(i)}], **kw)

    def asdk(i: int) -> Awaitable[object]:
        return async_sdk.add([{"role": "user", "content": text(i)}], **kw)  # type: ignore[no-any-return]

    def araw(i: int) -> Awaitable[object]:
        return async_raw.add([{"role": "user", "content": text(i)}], **kw)  # type: ignore[no-any-return]

    sdk(0)  # starts the producer, its sender and the first connection
    producer = _producer.current()
    if producer is None:
        raise RuntimeError("the SDK did not start: check the MEMVOY_* settings")

    def flush() -> None:
        if not producer.flush(30.0):
            raise RuntimeError("the collector did not accept every batch")

    flush()
    out: dict[str, Any] = {}
    if name == "rate":
        url = os.environ["MEMVOY_ENDPOINT"] + "/count"
        before, dropped = collected(url), producer.dropped_total
        sent = int(RATE * seconds)
        with CpuBoundAgent():
            begin_paced = time.monotonic()
            for i in range(sent):
                time.sleep(max(0.0, begin_paced + i / RATE - time.monotonic()))
                sdk(1000 + i)
            last = time.monotonic()
            while collected(url) - before < sent and time.monotonic() < last + 1.0:
                time.sleep(0.02)
            accepted = collected(url) - before
            drain = time.monotonic() - last
            # Capacity: a backlog of CAPACITY_EVENTS queued at once, drained next to the busy agent.
            before = collected(url)
            begin = time.monotonic()
            for i in range(CAPACITY_EVENTS):
                sdk(100_000 + i)
            while collected(url) - before < CAPACITY_EVENTS and time.monotonic() < begin + 60:
                time.sleep(0.02)
            drained = collected(url) - before
            capacity = drained / (time.monotonic() - begin)
        out.update(
            sent=sent,
            sent_per_s=round(sent / (last - begin_paced), 1),
            accepted_within_1s=accepted,
            drain_ms=round(drain * 1000),
            capacity_per_s=round(capacity, 1),
            dropped=producer.dropped_total - dropped,
        )
        return out
    if name == "busy":
        calls = min(calls, BUSY_CALLS)
    block = IDLE_BLOCK if name == "idle" else calls
    sync_run = (lambda f, n, s=0, b=None: measure(f, n, s, b), sdk, raw)
    async_run = (lambda f, n, s=0, b=None: measure_async(f, n, s, b), asdk, araw)
    fillers = iter(range(10**6, 10**7))
    met_busy: list[bool] = []

    def pause() -> int:
        """Sleep GAP_S, as an agent waiting on I/O; the call is due when the sleep ends."""
        due = time.perf_counter_ns() + int(GAP_S * 1e9)
        time.sleep(GAP_S)
        return due

    def keep_busy() -> int:
        while producer.status()["queued"] < BACKLOG:
            sdk(next(fillers))
        due = pause()
        met_busy.append(producer.status()["queued"] > 0)
        return due

    def series(runner: Any, run_sdk: Any, before: Before | None, base: int) -> Samples:
        cpu: list[int] = []
        wall: list[int] = []
        for start in range(0, calls, block):
            c, w = runner(run_sdk, min(block, calls - start), base + start, before)
            cpu += c
            wall += w
            if name == "idle":
                flush()  # outside the timing: the sender works between blocks only
        return cpu, wall

    for mode, (runner, run_sdk, run_raw) in (("sync", sync_run), ("asyncio", async_run)):
        runner(run_sdk, 50, 1)  # warm up
        flush()
        # Every phase times calls after a pause (the lock-wait check compares these); the idle phase
        # also times them back to back, for the caller CPU (a call after a sleep runs on cold caches).
        cpu, wall = series(runner, run_sdk, keep_busy if name == "busy" else pause, 100)
        out[mode] = {"wait": p99([w - c for c, w in zip(cpu, wall, strict=True)]), "wall": p99(wall)}
        if name == "idle":
            cpu, _ = series(runner, run_sdk, None, 100 + calls)
            base_cpu, _ = runner(run_raw, calls)
            out[mode].update(cpu=p99(cpu), base_cpu=p99(base_cpu))
        if name == "busy":  # the share of measured calls that found events still waiting for the sender
            out[mode]["met_busy_sender"] = round(sum(met_busy) / max(1, len(met_busy)), 3)
            met_busy.clear()
        flush()
    return out


def run(calls: int, seconds: float) -> dict[str, Any]:
    collector = subprocess.Popen([sys.executable, "-I", "-c", COLLECTOR], stdout=subprocess.PIPE, text=True)
    try:
        assert collector.stdout is not None
        port = int(collector.stdout.readline())
        base = {k: v for k, v in os.environ.items() if not k.startswith("MEMVOY_")}
        results: dict[str, dict[str, Any]] = {}
        for name, extra in PHASE_ENV.items():
            env = dict(
                base,
                MEMVOY_ENDPOINT=f"http://127.0.0.1:{port}",
                MEMVOY_TOKEN="mvt_bench",
                MEMVOY_HMAC_KEY=KEY,
                MEMVOY_SPILL_DIR=tempfile.mkdtemp(prefix="memvoy-bench-"),
                MEMVOY_AGENT="bench",
                **extra,
            )
            args = ["--phase", name, "--calls", str(calls), "--seconds", str(seconds)]
            done = subprocess.run(
                [sys.executable, os.path.abspath(__file__), *args],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=900,
            )
            results[name] = json.loads(done.stdout.strip().splitlines()[-1])
    finally:
        collector.terminate()
        collector.wait(5)
    idle, busy = results["idle"], results["busy"]
    return {
        "caller_ms_p99": {m: round(idle[m]["cpu"] - idle[m]["base_cpu"], 4) for m in ("sync", "asyncio")},
        "sender_lock_wait_ms_p99": {
            m: round(busy[m]["wait"] - idle[m]["wait"], 4) for m in ("sync", "asyncio")
        },
        "sender_wall_ms_p99": {m: round(busy[m]["wall"] - idle[m]["wall"], 4) for m in ("sync", "asyncio")},
        "rate": results["rate"],
        "phases": {"idle": idle, "busy": busy},
    }


def verdict(out: dict[str, Any]) -> list[str]:
    failures = []
    for mode, ms in out["caller_ms_p99"].items():
        if ms >= CALLER_P99_MS:
            failures.append(f"caller-thread time {mode}: {ms} ms p99 (limit < {CALLER_P99_MS})")
    for mode, ms in out["sender_lock_wait_ms_p99"].items():
        if ms > LOCK_WAIT_MS:
            failures.append(f"sender lock wait {mode}: {ms} ms p99 (limit <= {LOCK_WAIT_MS})")
    rate = out["rate"]
    if rate["sent_per_s"] < 0.98 * RATE:
        failures.append(f"the paced run went out below {RATE}/s, so it proves nothing: {rate}")
    if rate["accepted_within_1s"] < rate["sent"] or rate["dropped"]:
        failures.append(f"sender fell behind {RATE} x 8 KB events/s: {rate}")
    if rate["capacity_per_s"] < RATE:
        failures.append(f"sender drains a backlog below {RATE} x 8 KB events/s: {rate}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--calls", type=int, default=2000, help="calls per measured phase and mode")
    parser.add_argument("--seconds", type=float, default=5.0, help="length of the rate check")
    parser.add_argument("--json", action="store_true", help="print the results as one JSON line")
    parser.add_argument("--phase", choices=sorted(PHASE_ENV), help=argparse.SUPPRESS)  # internal
    args = parser.parse_args(argv)
    if args.phase:
        sys.stdout.write(json.dumps(phase(args.phase, args.calls, args.seconds)) + "\n")
        return 0
    out = run(args.calls, args.seconds)
    failures = verdict(out)
    out["pass"] = not failures
    if args.json:
        lines = [json.dumps(out)]
    else:
        lines = [json.dumps(out, indent=2), *(f"FAIL: {f}" for f in failures)]
        lines.append(f"{'PASS' if not failures else 'FAILED'} (python {sys.version.split()[0]})")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
