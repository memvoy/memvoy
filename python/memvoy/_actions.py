"""tool.action events: the steps of a run (design 5.7; Trace "Why did it do that?"; task a2b08964).

Public API (Maruf, ask 27ab1934 A): `memvoy.action()`, one call that works as a `with` block and as a
decorator::

    with memvoy.run():
        with memvoy.action("escalate_ticket", args={"ticket": ticket_id}):
            escalate(ticket_id)

    @memvoy.action                       # name = the function's name
    def lookup_order(order_id: str) -> dict: ...

    @memvoy.action("crm.lookup", hash_args=True, kind="tool_call")
    async def lookup(customer_id: str) -> dict: ...

Each step becomes one tool.action event in the current run: action (`kind`: tool_call, output or
handoff), name, start and end times, status ("error" when the block or call raises, including
cancellation: the schema has only ok|error) and the current OpenTelemetry span id. `args=` (with block)
or `hash_args=True` (decorator: the call's arguments by parameter name, defaults applied, without
self/cls) add `args_hash`, a keyed hash; the raw arguments never leave the host.

Cost on the caller's thread: two timestamps and a queue put, plus a bounded copy of the arguments when
asked for (at most MAX_ARGS_NODES values, sizes checked before any scan). Larger arguments, or values
JSON cannot hold (objects, bytes, sets, non-str dict keys), leave `args_hash` out, so an equal
`args_hash` always means equal arguments. JCS and HMAC run on the sender thread (design 9.9).

Never raises into the caller and never changes what the wrapped code returns or raises: an invalid name
or kind logs one warning and records nothing. As a decorator it supports plain and async functions;
generator functions are left unwrapped (one warning), since a step would end before iteration starts.
Decorate the async function itself: an async callable that `inspect.iscoroutinefunction` does not detect
(an object with `async def __call__`, a wrapper without `functools.wraps`) is timed only until it returns
its awaitable, and its errors are not seen.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
import re
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, TypeVar, overload

from . import _context, _events
from ._errors import HashInputError

ACTIONS = ("tool_call", "output", "handoff")
NAME = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")  # tool.action name pattern
SPAN_ID = re.compile(r"[0-9a-f]{16}")
MAX_ARGS_NODES = 256  # values in the args snapshot (~1 us each on the caller); beyond, no args_hash
MAX_ARGS_DEPTH = 32
_NO_ARGS: Any = object()
_SCALARS = frozenset((bool, int, float, str))

F = TypeVar("F", bound=Callable[..., Any])


class _Skip(Exception):
    """The arguments get no args_hash: too large, too deep, or a value JSON cannot hold."""


class Pending:
    """A started step: `end()` turns it into one tool.action event."""

    __slots__ = ("name", "action", "started_at", "span_id", "args")

    def __init__(self, name: str, action: str, started_at: str, span_id: str | None, args: object) -> None:
        self.name = name
        self.action = action
        self.started_at = started_at
        self.span_id = span_id
        self.args = args


def valid(name: object, action: object) -> bool:
    """Whether a step name and kind fit the schema (warns once otherwise)."""
    if not isinstance(name, str) or not NAME.fullmatch(name):
        _context._warn_invalid("action name")
        return False
    if action not in ACTIONS:
        _context._warn_invalid("action kind")
        return False
    return True


def snapshot(args: object) -> object:
    """A JSON copy of `args` for args_hash, or _NO_ARGS when it has more than MAX_ARGS_NODES values, is
    nested deeper than MAX_ARGS_DEPTH, or holds a value JSON cannot hold (an object, bytes, a set, a dict
    with non-str keys). Leaving the hash out keeps "equal args_hash" meaning "equal arguments".

    Sizes are checked before any scan, so a huge list or dict costs O(1) on the caller's thread."""
    budget = [MAX_ARGS_NODES]

    def copy(v: object, depth: int) -> object:
        budget[0] -= 1
        if budget[0] < 0 or depth > MAX_ARGS_DEPTH:
            raise _Skip
        t = type(v)
        if t in _SCALARS or v is None:
            return v
        if isinstance(v, (list, tuple)):
            if len(v) > budget[0]:  # before any scan: a 1M-element list stops here
                raise _Skip
            if all(type(x) in _SCALARS for x in v):  # flat list of scalars: one pass, one budget step each
                budget[0] -= len(v)
                return list(v)
            return [copy(x, depth + 1) for x in v]
        if isinstance(v, dict):
            if len(v) > budget[0]:
                raise _Skip
            if not all(isinstance(k, str) for k in v):
                raise _Skip
            return {k: copy(x, depth + 1) for k, x in v.items()}
        if isinstance(v, (bool, int, float, str)):  # subclasses (IntEnum, str enums): their JSON value
            return v
        raise _Skip

    try:
        return copy(args, 0)
    except _Skip:
        return _NO_ARGS


def _args_snapshot(args: object) -> object:
    """snapshot(args) for a dict, list or tuple. JCS hashes only an object or array at the top level, so a
    scalar (`args=ticket_id`) warns once and the step is recorded without args_hash."""
    if args is _NO_ARGS:
        return _NO_ARGS
    if not isinstance(args, (dict, list, tuple)):
        _context._warn_invalid("action args (pass a dict or list)")
        return _NO_ARGS
    return snapshot(args)


def otel_span_id() -> str | None:
    """The current OpenTelemetry span id, if OTel is loaded and a span is active (never imports OTel)."""
    trace = sys.modules.get("opentelemetry.trace")
    if trace is None:
        return None
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.span_id, "016x") if ctx.is_valid else None


def _ts(t: float | None = None) -> str:
    when = datetime.now(timezone.utc) if t is None else datetime.fromtimestamp(t, timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def begin(name: str, action: str = "tool_call", args: object = _NO_ARGS) -> Pending | None:
    """Start a step on the caller's thread. None when nothing will be recorded (SDK off, bad input)."""
    if not _events.capturing() or not valid(name, action):
        return None
    ok, span_id = _events.attempt(otel_span_id)
    snap = _args_snapshot(args)
    return Pending(name, action, _ts(), span_id if ok else None, snap)


def end(pending: Pending | None, exc: BaseException | None = None) -> None:
    """Queue the step's tool.action: status "error" when `exc` is set."""
    if pending is not None:
        _events.safe(_queue, pending, _ts(), "error" if exc is not None else "ok")


def record(
    name: str,
    *,
    started_at: float,
    ended_at: float,
    status: str = "ok",
    action: str = "tool_call",
    args: object = _NO_ARGS,
    span_id: str | None = None,
) -> None:
    """Queue a finished step with caller-supplied POSIX times (internal: framework callbacks later)."""
    if not _events.capturing() or not valid(name, action):
        return
    if status not in ("ok", "error") or not (
        isinstance(started_at, (int, float)) and isinstance(ended_at, (int, float)) and started_at <= ended_at
    ):
        _context._warn_invalid("action times or status")
        return
    if span_id is not None and (not isinstance(span_id, str) or not SPAN_ID.fullmatch(span_id)):
        span_id = None
    snap = _args_snapshot(args)
    _events.safe(_queue, Pending(name, action, _ts(started_at), span_id, snap), _ts(ended_at), status)


def _queue(pending: Pending, ended_at: str, status: str) -> None:
    active = _events.active()
    if active is None:
        return
    settings, hasher = active
    event: dict[str, object] = {
        "kind": "tool.action",
        "action": pending.action,
        "name": pending.name,
        "started_at": pending.started_at,
        "ended_at": ended_at,
        "status": status,
    }
    if pending.span_id is not None:
        event["span_id"] = pending.span_id
    jobs = None
    if pending.args is not _NO_ARGS:
        args = pending.args
        jobs = _events.TextJobs(hasher)

        def hash_args() -> None:  # on the sender thread
            try:
                event["args_hash"] = hasher.args(args)
            except HashInputError:  # e.g. a number outside the JCS range: no args_hash
                pass

        jobs.late.append(hash_args)
    _events.emit(settings, event, text=jobs)


# --- public: memvoy.action() ------------------------------------------------------------------------------


class _Step:
    """One open `with` step. It is open while it is in its Action's `_open` list; removing it from that
    list (atomic under the GIL) is the claim that lets exactly one exit end it."""

    __slots__ = ("pending",)

    def __init__(self, pending: Pending | None) -> None:
        self.pending = pending


# Steps open in `with` blocks, per thread and asyncio task: (Action, _Step) pairs, innermost last. One
# module-level ContextVar, so one stored Action entered from two threads or tasks at once pairs each end
# with its own start. An exit in another context than its enter (FastAPI runs a sync `yield` dependency's
# enter and exit in separate copied contexts) finds nothing here and falls back to the Action's own list.
_open: contextvars.ContextVar[tuple[tuple[Action, _Step], ...]] = contextvars.ContextVar(
    "memvoy_open_actions", default=()
)


class Action:
    """One step: a `with` block or a decorator. Returned by `memvoy.action()`; see the module docstring.

    `args=` is for `with` blocks; a decorator hashes the call's arguments with `hash_args=True` instead
    (a decorator given `args=` warns once and ignores them). One Action can be stored and reused, nested
    or from several threads and tasks at once. When a `with` block ends in another context than it
    started in, it ends the Action's most recent open step (exact unless that stored Action is also open
    elsewhere at the same time)."""

    __slots__ = ("_name", "_kind", "_args", "_hash_args", "_open")

    def __init__(self, name: str | None, kind: str, args: object, hash_args: bool) -> None:
        self._name = name
        self._kind = kind
        self._args = args
        self._hash_args = hash_args
        self._open: list[_Step] = []  # open steps of this Action, in any context, oldest first

    def __enter__(self) -> Action:
        pending = None
        if self._name is None:
            _context._warn_invalid("action name")  # a with block needs a name
        else:
            pending = _safe_begin(self._name, self._kind, self._args)
        step = _Step(pending)
        self._open.append(step)
        _open.set(_open.get() + ((self, step),))
        return self

    def __exit__(self, exc_type: object, exc: BaseException | None, tb: object) -> None:
        stack = _open.get()
        found: _Step | None = None
        for i in range(len(stack) - 1, -1, -1):  # this Action's innermost entry; normally the last
            action, step = stack[i]
            if action is self:
                stack = stack[:i] + stack[i + 1 :]  # ours, or stale (ended from another context): drop
                if self._claim(step):
                    found = step
                    break
        if stack is not _open.get():
            _open.set(stack)
        if found is None:  # entered in another context: end this Action's most recent open step
            try:
                found = self._open.pop()
            except IndexError:
                return
        end(found.pending, exc)

    def _claim(self, step: _Step) -> bool:
        try:
            self._open.remove(step)
        except ValueError:
            return False
        return True

    def __call__(self, fn: F) -> F:
        name = self._name if self._name is not None else getattr(fn, "__name__", None)
        kind = self._kind
        if self._args is not _NO_ARGS:
            _context._warn_invalid("action args= on a decorator (use hash_args=True)")
        if inspect.isgeneratorfunction(fn) or inspect.isasyncgenfunction(fn):
            _context._warn_invalid("action decorator on a generator function")
            return fn
        bind = _binder(fn) if self._hash_args else None

        def start(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Pending | None:
            call_args = _NO_ARGS
            if bind is not None:
                ok, bound = _events.attempt(bind, args, kwargs)
                call_args = bound if ok else _NO_ARGS
            return _safe_begin(name, kind, call_args)

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def awrapper(*args: Any, **kwargs: Any) -> Any:
                pending = start(args, kwargs)
                try:
                    result = await fn(*args, **kwargs)
                except BaseException as exc:
                    end(pending, exc)
                    raise
                end(pending)
                return result

            return awrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            pending = start(args, kwargs)
            try:
                result = fn(*args, **kwargs)
            except BaseException as exc:
                end(pending, exc)
                raise
            end(pending)
            return result

        return wrapper  # type: ignore[return-value]


def _safe_begin(name: object, kind: str, args: object) -> Pending | None:
    ok, pending = _events.attempt(begin, name, kind, args)
    return pending if ok else None


def _binder(fn: Callable[..., Any]) -> Callable[[tuple[Any, ...], dict[str, Any]], object] | None:
    """The call's arguments by parameter name (without self/cls), for hash_args. Signature once, here."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return None
    first = next(iter(sig.parameters), None)
    skip = first if first in ("self", "cls") else None

    def bind(args: tuple[Any, ...], kwargs: dict[str, Any]) -> object:
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()  # f(x) and f(x, limit=5) are the same call, so the same hash
        arguments = bound.arguments
        if skip is not None:
            arguments.pop(skip, None)
        return arguments

    return bind


@overload
def action(name: F, /) -> F: ...


@overload
def action(
    name: str | None = None, /, *, kind: str = "tool_call", args: object = ..., hash_args: bool = False
) -> Action: ...


def action(
    name: Any = None, /, *, kind: str = "tool_call", args: object = _NO_ARGS, hash_args: bool = False
) -> Any:
    """A step of the current run, recorded as one tool.action event.

    `with memvoy.action("escalate_ticket", args={...}):`, `@memvoy.action`, or
    `@memvoy.action("crm.lookup", hash_args=True)`. `kind` is "tool_call" (default), "output" or
    "handoff". `args` (with block; a dict or list) or `hash_args` (decorator) add a keyed hash of the
    arguments; the raw values never leave the host. Never raises; see the module docstring for limits."""
    if callable(name) and not isinstance(name, str):  # bare @memvoy.action
        return Action(None, kind, _NO_ARGS, hash_args)(name)
    return Action(name, kind, args, hash_args)
