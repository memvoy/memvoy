"""Common event fields and emission for store hooks (design 5.2, 5.4, 9.2, 9.5).

`emit()` adds `ts`, `agent`, `run` and `op_id`, sends `run.start` the first time this producer sees a
run, and queues the event. `safe()` is the hook boundary: a capture failure is counted and logged by
class name, never raised into the caller (design 9.3, 9.7).
"""

from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from . import _config, _context, _producer
from ._config import Settings
from ._keys import Hasher

logger = logging.getLogger(__name__)

MAX_SEEN_RUNS = 10_000
MODEL_LABEL = re.compile(r"[\x21-\x7e]+( [\x21-\x7e]+)?")  # defs.json model_label
KEY_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")  # defs.json key_name
CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")  # defs.json class_name

_seen_lock = threading.Lock()
_seen_runs: OrderedDict[tuple[str, str, str, str], None] = OrderedDict()  # (producer, agent, source, ref)
failures = 0
_warned_failure = False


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


def native(hasher: Hasher, value: object) -> dict[str, str] | None:
    """A {v, h} pair for a store-native value (ids, scope values), or None if it cannot be one."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str) or not 0 < len(value) <= 1024:
        return None
    return {"v": value, "h": hasher.native(value)}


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
        failures += 1
        if not _warned_failure:
            _warned_failure = True
            logger.warning("memvoy: capture failed (%s); further failures are counted only", error_class(exc))


def active() -> tuple[Settings, Hasher] | None:
    """Current settings and hasher when the SDK is enabled; None means pure pass-through."""
    settings = _config.current()
    if not settings.enabled or settings.hasher is None:
        return None
    return settings, settings.hasher


def emit(
    settings: Settings,
    event: dict[str, object],
    *,
    call_agent: str | None = None,
    framework_ref: object = None,
    framework: str = "none",
) -> None:
    """Fill the common fields and queue the event (plus `run.start` for a run seen for the first time)."""
    producer = _producer.get(settings)
    hasher = settings.hasher
    if producer is None or hasher is None:
        return
    agent, _ = _context.resolve_agent(call_agent, settings.agent)
    run = _context.resolve_run(
        producer_id=producer.id, agent_name=agent, hasher=hasher, framework_ref=framework_ref
    )
    ts = now_ts()
    key = (producer.id, agent, run["link_source"], run["ref"])
    with _seen_lock:
        first = key not in _seen_runs
        if first:
            _seen_runs[key] = None
            if len(_seen_runs) > MAX_SEEN_RUNS:
                _seen_runs.popitem(last=False)
    if first:
        start: dict[str, object] = {"kind": "run.start", "ts": ts, "agent": agent, "run": run}
        explicit = _context.current_run()
        if run["link_source"] == "explicit" and explicit is not None and explicit.parent_ref:
            start["parent_run_ref"] = explicit.parent_ref
        start["framework"] = framework if run["link_source"] == "framework" else "none"
        producer.capture(start)
    event.update({"ts": ts, "agent": agent, "run": run})
    producer.capture(event)


def _on_run_end(run: _context.Run) -> None:
    """`run.end` for an explicit run that produced memory activity in this process."""
    current = active()
    if current is None or _producer._producer is None:
        return
    settings, _ = current
    producer = _producer._producer
    with _seen_lock:
        agents = [k[1] for k in _seen_runs if k[0] == producer.id and k[2] == "explicit" and k[3] == run.ref]
    for agent in agents:
        end: dict[str, object] = {
            "kind": "run.end",
            "ts": now_ts(),
            "agent": agent,
            "run": {"ref": run.ref, "link_source": "explicit"},
            "status": run.status or "unknown",
        }
        if run.error_class and CLASS_NAME.fullmatch(run.error_class):
            end["error_class"] = run.error_class
        producer.capture(end)


def _run_end_listener(run: _context.Run) -> None:
    safe(_on_run_end, run)


_context.run_end_listeners.append(_run_end_listener)
