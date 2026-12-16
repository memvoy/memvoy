"""Speed of the sensitive-data detectors (memvoy._detect, F2 zero-setup protection).

    python bench/bench_detect.py

Targets (hub briefs/f2-sdk-detectors.md): a typical 2 KB memory in at most 0.2 ms and 100 KB in at most
10 ms, all categories. Two texts per size: "typical" is agent-memory prose with a few dates, versions,
numbers, URLs and code; "trap-dense" is the negatives corpus (dates, ids, hashes, IPs, prices, ...)
repeated, which is the worst realistic case for the number scan. Each figure is the best of 5 runs of
the mean wall time per call. The read-time check asks only for credential, payment_card and gov_id.
"""

from __future__ import annotations

import os
import random
import sys
import time
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from memvoy._detect import CATEGORIES, detect  # noqa: E402

READ_TIME = ("credential", "payment_card", "gov_id")
SENTENCES = [
    "The user prefers dark mode and wants a weekly summary every Friday.",
    "Project Atlas ships v2.14.3 on 2026-03-15; the rollout starts at 09:30 UTC.",
    "Remember that the staging database runs on port 5432 and the cache on 6379.",
    "They asked to keep answers short and to cite the design doc section numbers.",
    "Last review found 12 flaky tests in the payments-service; 3 are fixed.",
    "See https://docs.example.com/guides/setup#install for the install steps.",
    "The on-call rotation changes every Monday; Sam covers weeks 14 to 17.",
    "Use `pytest -q tests/test_api.py -k 'not slow'` before pushing.",
    "Budget for the offsite is 4,500 USD; flights are booked for May 3.",
    "Customer asked whether exports include deleted items (they do not).",
    "Latency p99 dropped from 420 ms to 180 ms after the index change.",
    "Next sync: Thursday 14:00, agenda in the shared notes under item 7.",
]


def typical(n: int, seed: int = 1) -> str:
    r = random.Random(seed)
    out: list[str] = []
    size = 0
    while size < n:
        s = r.choice(SENTENCES)
        out.append(s)
        size += len(s) + 1
    return " ".join(out)[:n]


def trap_dense(n: int) -> str:
    text = (Path(__file__).resolve().parents[1] / "tests" / "detect_corpus" / "negatives.jsonl").read_text()
    return (text * (n // len(text) + 1))[:n]


def per_call_ms(fn: Callable[[], object], target_seconds: float = 0.3) -> float:
    reps = 1
    while True:
        started = time.perf_counter()
        for _ in range(reps):
            fn()
        if time.perf_counter() - started > target_seconds / 5:
            break
        reps *= 2
    best = float("inf")
    for _ in range(5):
        started = time.perf_counter()
        for _ in range(reps):
            fn()
        best = min(best, (time.perf_counter() - started) / reps)
    return best * 1e3


def out(line: str) -> None:
    sys.stdout.write(line + "\n")


def main() -> None:
    load = os.getloadavg() if hasattr(os, "getloadavg") else (float("nan"),) * 3
    out(f"python {sys.version.split()[0]}, {os.cpu_count()} CPUs, load average {load[0]:.1f} {load[1]:.1f}")
    out(f"{'text':<11} {'size':>6} {'all categories':>15} {'read-time check':>16}")
    for name, make in (("typical", typical), ("trap-dense", trap_dense)):
        for size in (2_000, 100_000):
            text = make(size)
            all_ms = per_call_ms(lambda text=text: detect(text))
            read_ms = per_call_ms(lambda text=text: detect(text, READ_TIME))
            out(f"{name:<11} {size // 1000:>4}KB {all_ms:>12.3f} ms {read_ms:>13.3f} ms")
    text = trap_dense(100_000)
    out(
        "per category, trap-dense 100KB: "
        + ", ".join(f"{c} {per_call_ms(lambda c=c: detect(text, (c,))):.2f}" for c in CATEGORIES)
        + " ms"
    )


if __name__ == "__main__":
    main()
