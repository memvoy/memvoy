"""Common event fields and emission for store hooks (design 5.2, 5.4, 9.2, 9.5).

`emit()` adds `ts`, `agent`, `run` and `op_id`, sends `run.start` the first time this producer sees a
run, and queues the event. `TextJobs` defers content hashes and fingerprints to the sender thread
(design 9.9: they cost ~14 us per sentence, far past the caller budget for long inputs). `safe()` is
the hook boundary: a capture failure is counted and logged by class name, never raised into the caller
(design 9.3, 9.7).
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any

from . import _config, _context, _labels, _producer
from ._config import Settings
from ._keys import Hasher

logger = logging.getLogger(__name__)

MAX_SEEN_RUNS = 10_000
MODEL_LABEL = re.compile(r"[\x21-\x7e]+( [\x21-\x7e]+)?")  # defs.json model_label
KEY_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")  # defs.json key_name
CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")  # defs.json class_name

_seen_lock = threading.Lock()
Skipped = tuple[str, str]  # run.start memory_skipped entry: (store_kind, reason)
# (producer, agent, link source, run ref) -> (the agent's agent_source when it differs from the
# producer's, the memory_skipped entries this process's run.start events for the run carried)
_seen_runs: OrderedDict[tuple[str, str, str, str], tuple[str | None, frozenset[Skipped]]] = OrderedDict()
failures = 0
_failures_lock = threading.Lock()
_warned_failure = False


class TextJobs:
    """Text fields of one event, hashed on the sender thread: `out[key]` = content hash, `out["fps"]` =
    fingerprints (omitted when empty, or not asked for: `fps=False`). The event is only serialized after
    `__call__` ran."""

    def __init__(self, hasher: Hasher) -> None:
        self.hasher = hasher
        self.items: list[tuple[dict[str, object], str, str, bool]] = []
        self.labelled: list[tuple[dict[str, object], str]] = []
        self.late: list[Callable[[], None]] = []
        self.size = 0

    def add(
        self,
        text: object,
        out: dict[str, object],
        key: str = "content_hash",
        fps: bool = True,
        labels: bool = False,
    ) -> None:
        """`labels`: also put the text's content labels (F2, `_labels`) on `out`; left out (not scanned)
        if a detector fails."""
        if isinstance(text, str):
            self.items.append((out, key, text, fps))
            self.size += len(text)
            if labels:
                self.labelled.append((out, text))

    def __call__(self, event: dict[str, object]) -> None:
        # Runs on the sender thread, which hands over the GIL about every 2 ms (`_pace`): an
        # agent thread resuming after I/O would otherwise wait up to a whole switch interval (5 ms) per
        # handover, several times in one memory call (P1: sender-caused lock wait <= 5 ms). The cost is
        # hashing throughput next to a CPU-bound agent thread, which P1 sets at >= 50 x 8 KB events/s
        # (bench_sdk_overhead checks both; this reverses review #45 round 3, made before P1 was set).
        for out, key, text, with_fps in self.items:
            _pace()
            out[key] = self.hasher.content(text)
            if with_fps:
                fps = self.hasher.fingerprints(text, _pace)
                if fps:
                    out["fps"] = fps
        for out, text in self.labelled:
            ok, found = attempt(_labels.scan, text, pace=_pace)
            if ok:
                out["labels"] = _labels.wire(found)
        for job in self.late:  # more work on the event's fields, here off the caller's thread
            safe(job)


PACE_S = 0.002  # the sender's longest stretch of hashing between GIL handovers
_paced_at = 0.0


def _pace() -> None:
    """On the sender thread: release the GIL (sleep(0)) once PACE_S has passed since the last time,
    so a waiting agent thread takes it at once instead of after a switch interval."""
    global _paced_at
    now = time.perf_counter()
    if now - _paced_at >= PACE_S:
        time.sleep(0)
        _paced_at = time.perf_counter()


def now_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def label(value: object) -> str | None:
    """A model/prompt/library label if it fits the schema, else None (never truncated into a lie)."""
    return value if isinstance(value, str) and len(value) <= 128 and MODEL_LABEL.fullmatch(value) else None


def key_names(keys: object, limit: int = 64) -> list[str]:
    """Metadata key names only (never values), schema-valid, at most `limit`."""
    if not isinstance(keys, dict):
        return []
    return [k for k in keys if isinstance(k, str) and KEY_NAME.fullmatch(k)][:limit]


def native_value(value: object) -> str | None:
    """A store-native value (ids, scope values) as sent, or None if it cannot be one (no hashing)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    return value if isinstance(value, str) and 0 < len(value) <= 1024 else None


def native(hasher: Hasher, value: object) -> dict[str, str] | None:
    """A {v, h} pair for a store-native value (ids, scope values), or None if it cannot be one."""
    v = native_value(value)
    return None if v is None else {"v": v, "h": hasher.native(v)}


def scope(hasher: Hasher, values: dict[str, object]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for key, value in values.items():
        pair = native(hasher, value)
        if pair is not None:
            out[key] = pair
    return out


def error_class(exc: BaseException) -> str:
    name = type(exc).__name__
    return name if CLASS_NAME.fullmatch(name) else "Exception"


def safe(fn: Callable[..., None], *args: Any, **kwargs: Any) -> None:
    """Run a capture function; never raise into the store call (design 9.3)."""
    global failures, _warned_failure
    try:
        fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - SDK boundary: capture must never break the caller
        with _failures_lock:
            failures += 1
            warn, _warned_failure = not _warned_failure, True
        if warn:
            logger.warning("memvoy: capture failed (%s); further failures are counted only", error_class(exc))


def attempt(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> tuple[bool, Any]:
    """Like `safe`, and returns (True, fn's value), or (False, None) when it failed."""
    global failures, _warned_failure
    try:
        return True, fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - SDK boundary: capture must never break the caller
        with _failures_lock:
            failures += 1
            warn, _warned_failure = not _warned_failure, True
        if warn:
            logger.warning("memvoy: capture failed (%s); further failures are counted only", error_class(exc))
        return False, None


def active(call_agent: str | None = None) -> tuple[Settings, Hasher] | None:
    """Settings and hasher for an event of the current agent when the SDK is enabled; None means pure
    pass-through. `call_agent` is the store call's agent argument (design 9.2 "store_arg").

    With several agent files (`_config.Routing`) the agent is resolved first, since every file has its
    own hash key: its file's settings, else the default file's; with no default the event is not
    captured: counted (`_producer.status()["unrouted"]`, and `batch.unrouted` on every SDK batch) and
    logged once by source, never sent under another agent's token."""
    settings = _config.current()
    routing = settings.routing
    if routing is not None:
        name, source = _context.resolve_agent(call_agent, routing.name)
        routed = routing.agents.get(name) or routing.default
        if routed is None:
            _unrouted(source, routing)
            return None
        settings = routed
    if not settings.enabled or settings.hasher is None:
        return None
    return settings, settings.hasher


def capturing() -> bool:
    """Whether any event can be captured (cheap: no agent resolution)."""
    settings = _config.current()
    return settings.enabled or settings.routing is not None


_unrouted_logged: set[str] = set()


def _unrouted(source: str, routing: _config.Routing) -> None:
    with _failures_lock:
        first = source not in _unrouted_logged
        _unrouted_logged.add(source)
    if first:  # the source only: the name can be a user id or an email; file names are safe
        logger.warning(
            "memvoy: agent name from %s has no agent file and there is no default; its events are "
            "not captured; set MEMVOY_AGENT to one of: %s (reported once)",
            source,
            ", ".join(routing.agents),
        )
    _producer.count_unrouted(next(iter(routing.agents.values())))


def emit(
    settings: Settings,
    event: dict[str, object],
    *,
    call_agent: str | None = None,
    framework_ref: object = None,
    framework: str = "none",
    text: TextJobs | None = None,
) -> None:
    """Fill the common fields and queue the event (plus `run.start` for a run seen for the first time).
    `text` holds the event's text fields, hashed later on the sender thread."""
    started = start_run(settings, call_agent=call_agent, framework_ref=framework_ref, framework=framework)
    if started is None:
        return
    producer, ts, agent, run, source = started
    event.update({"ts": ts, "agent": agent, "run": run})
    if source is not None:
        event["agent_source"] = source
    if text is not None and (text.items or text.late):
        producer.capture(event, text, text.size)
    else:
        producer.capture(event)


def start_run(
    settings: Settings,
    *,
    call_agent: str | None = None,
    framework_ref: object = None,
    framework: str = "none",
    memory_skipped: Iterable[Skipped] = (),
) -> tuple[_producer.Producer, str, str, dict[str, str], str | None] | None:
    """Resolve the current agent and run and queue `run.start` if this producer has not seen the run.
    Returns (producer, ts, agent, run, agent_source) for the caller's event, or None when capture is off.
    agent_source is None when it equals the producer's (the wire leaves it out then, design 5.2).
    `memory_skipped`: (store_kind, reason) for each store whose memory events this process does not
    send for the run, on the run.start, so the platform can count and show it. An entry this process's
    run.start for the run did not carry queues another run.start with it: the ledger keeps every
    run.start, and the platform merges a run's entries."""
    producer = _producer.get(settings)
    hasher = settings.hasher
    if producer is None or hasher is None:
        return None
    agent, found = _context.resolve_agent(call_agent, settings.agent, settings.agent_pinned)
    source = found if found != _context.producer_agent(settings.agent)[1] else None
    run = _context.resolve_run(
        producer_id=producer.id, agent_name=agent, hasher=hasher, framework_ref=framework_ref
    )
    ts = now_ts()
    key = (producer.id, agent, run["link_source"], run["ref"])
    skipped = frozenset(memory_skipped)
    with _seen_lock:  # held while queueing run.start, so no event of the run gets a lower seq
        seen = _seen_runs.get(key)
        new = skipped - seen[1] if seen is not None else skipped
        if seen is None or new:
            start: dict[str, object] = {"kind": "run.start", "ts": ts, "agent": agent, "run": run}
            if source is not None:
                start["agent_source"] = source
            explicit = _context.current_run()
            if run["link_source"] == "explicit" and explicit is not None and explicit.parent_ref:
                start["parent_run_ref"] = explicit.parent_ref
            start["framework"] = framework if run["link_source"] == "framework" else "none"
            if new:
                start["memory_skipped"] = [{"store_kind": k, "reason": r} for k, r in sorted(new)]
            producer.capture(start)
            _seen_runs[key] = (source, skipped) if seen is None else (seen[0], seen[1] | skipped)
            if len(_seen_runs) > MAX_SEEN_RUNS:
                _seen_runs.popitem(last=False)
    return producer, ts, agent, run, source


def _on_run_end(run: _context.Run) -> None:
    """`run.end` for an explicit run that produced memory activity in this process, from each producer
    (agent file) that saw it."""
    producers = {p.id: p for p in _producer.producers()}
    if not producers or not capturing():
        return
    with _seen_lock:  # forget the run, so a later run with the same ref gets its own run.start
        keys = [k for k in _seen_runs if k[0] in producers and k[2] == "explicit" and k[3] == run.ref]
        ended = [(k[0], k[1], _seen_runs.pop(k)[0]) for k in keys]
    for producer_id, agent, source in ended:
        end: dict[str, object] = {"kind": "run.end", "ts": now_ts(), "agent": agent}
        if source is not None:
            end["agent_source"] = source
        end["run"] = {"ref": run.ref, "link_source": "explicit"}
        end["status"] = run.status or "unknown"
        if run.error_class and CLASS_NAME.fullmatch(run.error_class):
            end["error_class"] = run.error_class
        producers[producer_id].capture(end)


def _run_end_listener(run: _context.Run) -> None:
    safe(_on_run_end, run)


_context.run_end_listeners.append(_run_end_listener)
